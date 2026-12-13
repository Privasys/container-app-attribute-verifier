// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// The JWS general JSON serialization (RFC 7515 section 7.2.1) as RFC 9901
// section 8 uses it for an SD-JWT signed by several keys: one payload, one
// entry per signature. Disclosures and a key-binding JWT ride in the first
// signature's unprotected header only.

// JOSE algorithm names this package signs and verifies.
const (
	AlgES256   = "ES256"
	AlgMLDSA65 = "ML-DSA-65"
)

// RawSigner signs a JWS signing input with one key.
type RawSigner interface {
	Kid() string
	Alg() string
	SignRaw(input []byte) ([]byte, error)
}

// GeneralSignature is one entry of "signatures".
type GeneralSignature struct {
	Protected string         `json:"protected"`
	Header    map[string]any `json:"header,omitempty"`
	Signature string         `json:"signature"`
}

// General is a JWS in general JSON serialization.
type General struct {
	Payload    string             `json:"payload"`
	Signatures []GeneralSignature `json:"signatures"`
}

// SignGeneral signs payload once per signer, in order. disclosures and kbJWT
// (either may be empty) go in the first signature's unprotected header.
func SignGeneral(typ string, payload []byte, disclosures []string, kbJWT string, signers ...RawSigner) (*General, error) {
	if len(signers) == 0 {
		return nil, errors.New("jose: no signer")
	}
	g := &General{Payload: B64(payload)}
	seen := map[string]bool{}
	for i, s := range signers {
		if seen[s.Kid()] {
			return nil, errors.New("jose: a key signs twice")
		}
		seen[s.Kid()] = true
		h, err := json.Marshal(Header{Alg: s.Alg(), Typ: typ, Kid: s.Kid()})
		if err != nil {
			return nil, err
		}
		prot := B64(h)
		sig, err := s.SignRaw([]byte(prot + "." + g.Payload))
		if err != nil {
			return nil, err
		}
		e := GeneralSignature{Protected: prot, Signature: B64(sig)}
		if i == 0 {
			if len(disclosures) > 0 || kbJWT != "" {
				e.Header = map[string]any{}
			}
			if len(disclosures) > 0 {
				e.Header["disclosures"] = disclosures
			}
			if kbJWT != "" {
				e.Header["kb_jwt"] = kbJWT
			}
		}
		g.Signatures = append(g.Signatures, e)
	}
	return g, nil
}

// PinnedKey is a key the relying party pinned, with the algorithm it allows.
type PinnedKey struct {
	Kid string
	Alg string
	Key crypto.PublicKey
}

// GeneralPolicy says what a verifier accepts. It comes from the verifier's
// own pinned configuration, never from the token.
type GeneralPolicy struct {
	Typ string
	// Pair is the issuer's published key pair. Every signature present must
	// name one of its kids, with that key's alg, exactly once.
	Pair []PinnedKey
	// Verify lists the kids whose signatures must be present and verify. A
	// dual configuration names both; an ES256-only one names the ES256 kid,
	// and the other signature is then checked for its kid and alg only.
	Verify []string
}

// VerifiedGeneral is a general JWS whose signatures passed.
type VerifiedGeneral struct {
	Payload     []byte
	Disclosures []string
	KBJWT       string
	// Compact is the first signature's compact form (protected.payload.sig),
	// from which RFC 9901 section 8.1 builds the sd_hash input.
	Compact string
	// Verified lists the kids whose signatures were checked.
	Verified []string
}

// VerifyGeneral parses raw strictly and checks it against pol.
func VerifyGeneral(raw []byte, pol GeneralPolicy) (*VerifiedGeneral, error) {
	if err := StrictJSON(raw); err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, errors.New("jose: not a JSON object")
	}
	for k := range top {
		if k != "payload" && k != "signatures" {
			// Includes a flattened form mixed with the general one.
			return nil, fmt.Errorf("jose: unexpected member %q", k)
		}
	}
	var g General
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("jose: %w", err)
	}
	if len(g.Signatures) == 0 || len(g.Signatures) > len(pol.Pair) {
		return nil, errors.New("jose: wrong number of signatures")
	}
	payload, err := UnB64(g.Payload)
	if err != nil || g.Payload == "" {
		return nil, errors.New("jose: payload is not base64url")
	}
	pinned := map[string]PinnedKey{}
	for _, k := range pol.Pair {
		pinned[k.Kid] = k
	}
	mustVerify := map[string]bool{}
	for _, kid := range pol.Verify {
		if _, ok := pinned[kid]; !ok {
			return nil, errors.New("jose: policy verifies a kid outside the pair")
		}
		mustVerify[kid] = true
	}
	out := &VerifiedGeneral{Payload: payload}
	seen := map[string]bool{}
	for i, s := range g.Signatures {
		hb, err := UnB64(s.Protected)
		if err != nil {
			return nil, errors.New("jose: protected header is not base64url")
		}
		if err := StrictJSON(hb); err != nil {
			return nil, err
		}
		var h map[string]any
		if err := json.Unmarshal(hb, &h); err != nil {
			return nil, errors.New("jose: protected header is not JSON")
		}
		alg, _ := h["alg"].(string)
		kid, _ := h["kid"].(string)
		typ, _ := h["typ"].(string)
		if alg == "" || kid == "" || typ == "" {
			return nil, errors.New("jose: a protected header lacks alg, kid or typ")
		}
		if typ != pol.Typ {
			return nil, fmt.Errorf("jose: typ %q, want %q", typ, pol.Typ)
		}
		if _, crit := h["crit"]; crit {
			return nil, errors.New("jose: crit is not supported")
		}
		k, ok := pinned[kid]
		if !ok {
			return nil, errors.New("jose: a signature by a kid outside the pinned pair")
		}
		if alg != k.Alg {
			return nil, fmt.Errorf("jose: kid %s signs with %q, pinned %q", kid, alg, k.Alg)
		}
		if seen[kid] {
			return nil, errors.New("jose: a kid signs twice")
		}
		seen[kid] = true
		for name := range s.Header {
			switch {
			case name == "alg" || name == "kid" || name == "typ" || name == "crit":
				return nil, fmt.Errorf("jose: %q in an unprotected header", name)
			case i == 0 && (name == "disclosures" || name == "kb_jwt"):
			default:
				return nil, fmt.Errorf("jose: unprotected header member %q is not allowed here", name)
			}
		}
		sig, err := UnB64(s.Signature)
		if err != nil {
			return nil, errors.New("jose: signature is not base64url")
		}
		input := []byte(s.Protected + "." + g.Payload)
		if i == 0 {
			out.Compact = s.Protected + "." + g.Payload + "." + s.Signature
			if d, ok := s.Header["disclosures"]; ok {
				arr, ok := d.([]any)
				if !ok {
					return nil, errors.New("jose: disclosures is not an array")
				}
				for _, v := range arr {
					str, ok := v.(string)
					if !ok || str == "" {
						return nil, errors.New("jose: a disclosure is not a string")
					}
					out.Disclosures = append(out.Disclosures, str)
				}
			}
			if kb, ok := s.Header["kb_jwt"]; ok {
				str, ok := kb.(string)
				if !ok || str == "" {
					return nil, errors.New("jose: kb_jwt is not a string")
				}
				out.KBJWT = str
			}
		}
		if mustVerify[kid] {
			if err := verifyRaw(k, input, sig); err != nil {
				return nil, err
			}
			out.Verified = append(out.Verified, kid)
		}
	}
	for kid := range mustVerify {
		if !seen[kid] {
			return nil, fmt.Errorf("jose: the signature by %s is missing", kid)
		}
	}
	return out, nil
}

func verifyRaw(k PinnedKey, input, sig []byte) error {
	switch pub := k.Key.(type) {
	case *ecdsa.PublicKey:
		// The issuer emits low-s only, so a high-s signature is a malleated
		// copy (it would hash to another log leaf): refuse it. Phone
		// signatures (KB-JWTs) do not come through here.
		if k.Alg != AlgES256 || len(sig) != 64 || new(big.Int).SetBytes(sig[32:]).Cmp(new(big.Int).Rsh(pub.Curve.Params().N, 1)) > 0 || !VerifyES256Raw(pub, input, sig) {
			return fmt.Errorf("jose: bad signature by %s", k.Kid)
		}
		return nil
	case *mldsa.PublicKey:
		if k.Alg != AlgMLDSA65 || pub.Parameters() != mldsa.MLDSA65() || mldsa.Verify(pub, input, sig, nil) != nil {
			return fmt.Errorf("jose: bad signature by %s", k.Kid)
		}
		return nil
	}
	return fmt.Errorf("jose: unsupported pinned key %s", k.Kid)
}

// StrictJSON refuses duplicate object members anywhere in raw, and trailing
// data. encoding/json would silently keep the last duplicate.
func StrictJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := strictValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("jose: trailing data after JSON")
	}
	return nil
}

func strictValue(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return fmt.Errorf("jose: malformed JSON: %w", err)
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		keys := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("jose: malformed JSON: %w", err)
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("jose: malformed JSON object")
			}
			if keys[k] {
				return fmt.Errorf("jose: duplicate member %q", k)
			}
			keys[k] = true
			if err := strictValue(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := strictValue(dec); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("jose: malformed JSON: %w", err)
	}
	return nil
}

// SignCompact signs payload as a compact JWS with one RawSigner (so its gate
// runs), the header carrying alg, typ and kid.
func SignCompact(s RawSigner, typ string, payload any) (string, error) {
	h, err := json.Marshal(Header{Alg: s.Alg(), Typ: typ, Kid: s.Kid()})
	if err != nil {
		return "", err
	}
	p, err := Canonical(payload)
	if err != nil {
		return "", err
	}
	input := B64(h) + "." + B64(p)
	sig, err := s.SignRaw([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + B64(sig), nil
}
