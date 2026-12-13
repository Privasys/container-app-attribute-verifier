// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package sdjwt issues and checks SD-JWTs (RFC 9901) signed with the
// verifier's pair in general JSON serialization, and checks the key-binding
// JWT a holder adds when presenting one.
//
// Only top-level claims are selectively disclosable: that is all the
// verifier's credentials and proofs need, and it keeps the checks small.
package sdjwt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// SDAlg is the only digest algorithm issued and accepted.
const SDAlg = "sha-256"

// TypKB is the key-binding JWT's typ (RFC 9901 section 4.3).
const TypKB = "kb+jwt"

// reserved are claim names a disclosure may never carry.
var reserved = map[string]bool{"_sd": true, "_sd_alg": true, "...": true, "cnf": true, "iss": true, "vct": true, "status": true, "iat": true, "exp": true, "nbf": true}

// digest is base64url(SHA-256(ASCII(disclosure))).
func digest(d string) string {
	h := sha256.Sum256([]byte(d))
	return jose.B64(h[:])
}

// NewDisclosure encodes [salt, name, value] with a fresh 128-bit salt.
func NewDisclosure(name string, value any) (string, error) {
	if reserved[name] || name == "" {
		return "", fmt.Errorf("sdjwt: %q cannot be selectively disclosed", name)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	raw, err := json.Marshal([]any{jose.B64(salt), name, value})
	if err != nil {
		return "", err
	}
	return jose.B64(raw), nil
}

// Issue builds the payload: plain claims as given, plus one _sd digest per
// selectively disclosable claim (sorted, so their order reveals nothing),
// signs it with signers, and returns the general JWS with every disclosure.
func Issue(typ string, plain map[string]any, selective map[string]any, signers []jose.RawSigner) (*jose.General, error) {
	payload := map[string]any{}
	for k, v := range plain {
		if k == "_sd" || k == "_sd_alg" {
			return nil, fmt.Errorf("sdjwt: plain claim %q is reserved", k)
		}
		payload[k] = v
	}
	var disclosures, digests []string
	for name, value := range selective {
		if _, clash := payload[name]; clash {
			return nil, fmt.Errorf("sdjwt: %q is both plain and selective", name)
		}
		d, err := NewDisclosure(name, value)
		if err != nil {
			return nil, err
		}
		disclosures = append(disclosures, d)
		digests = append(digests, digest(d))
	}
	sort.Strings(digests)
	sort.Strings(disclosures)
	if len(digests) > 0 {
		payload["_sd"] = digests
		payload["_sd_alg"] = SDAlg
	}
	body, err := jose.Canonical(payload)
	if err != nil {
		return nil, err
	}
	return jose.SignGeneral(typ, body, disclosures, "", signers...)
}

// Credential is a verified SD-JWT: its plain claims with the presented
// disclosures folded in.
type Credential struct {
	Claims map[string]any
	// Disclosed names the claims that came from disclosures.
	Disclosed []string
	// SDHashInput is the RFC 9901 section 8.1 string a KB-JWT's sd_hash covers.
	SDHashInput string
	KBJWT       string
}

// Verify checks the signatures under pol, then every disclosure against the
// payload's _sd digests, then the validity claims against want (always).
// payload's _sd digests. Each disclosure must match exactly one digest, no
// digest twice, no disclosed name already plain, no reserved name.
func Verify(raw []byte, pol jose.GeneralPolicy, want Expect) (*Credential, error) {
	v, err := jose.VerifyGeneral(raw, pol)
	if err != nil {
		return nil, err
	}
	if err := jose.StrictJSON(v.Payload); err != nil {
		return nil, err
	}
	var claims map[string]any
	dec := json.NewDecoder(bytes.NewReader(v.Payload))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, errors.New("sdjwt: payload is not a JSON object")
	}
	digests := map[string]bool{}
	if sd, ok := claims["_sd"]; ok {
		if alg, _ := claims["_sd_alg"].(string); alg != SDAlg {
			return nil, fmt.Errorf("sdjwt: _sd_alg %q is not supported", claims["_sd_alg"])
		}
		arr, ok := sd.([]any)
		if !ok {
			return nil, errors.New("sdjwt: _sd is not an array")
		}
		for _, x := range arr {
			s, ok := x.(string)
			if !ok || digests[s] {
				return nil, errors.New("sdjwt: _sd holds a duplicate or a non-string")
			}
			digests[s] = true
		}
	} else if _, ok := claims["_sd_alg"]; ok {
		return nil, errors.New("sdjwt: _sd_alg without _sd")
	}
	delete(claims, "_sd")
	delete(claims, "_sd_alg")
	out := &Credential{Claims: claims, KBJWT: v.KBJWT}
	used := map[string]bool{}
	for _, d := range v.Disclosures {
		h := digest(d)
		if !digests[h] || used[h] {
			return nil, errors.New("sdjwt: a disclosure matches no digest, or one twice")
		}
		used[h] = true
		raw, err := jose.UnB64(d)
		if err != nil {
			return nil, errors.New("sdjwt: a disclosure is not base64url")
		}
		if err := jose.StrictJSON(raw); err != nil {
			return nil, err
		}
		var arr []any
		dd := json.NewDecoder(bytes.NewReader(raw))
		dd.UseNumber()
		if err := dd.Decode(&arr); err != nil || len(arr) != 3 {
			return nil, errors.New("sdjwt: a disclosure is not [salt, name, value]")
		}
		salt, ok1 := arr[0].(string)
		name, ok2 := arr[1].(string)
		if !ok1 || !ok2 || salt == "" || name == "" || reserved[name] {
			return nil, errors.New("sdjwt: a disclosure has a bad salt or name")
		}
		if _, clash := claims[name]; clash {
			return nil, fmt.Errorf("sdjwt: %q is disclosed twice or also plain", name)
		}
		claims[name] = arr[2]
		out.Disclosed = append(out.Disclosed, name)
	}
	var b strings.Builder
	b.WriteString(v.Compact)
	b.WriteString("~")
	for _, d := range v.Disclosures {
		b.WriteString(d)
		b.WriteString("~")
	}
	out.SDHashInput = b.String()
	if err := noNestedSD(claims); err != nil {
		return nil, err
	}
	if err := checkClaims(claims, want); err != nil {
		return nil, err
	}
	return out, nil
}

// KBCheck is what a key-binding JWT must match.
type KBCheck struct {
	Aud   string
	Nonce string
	Now   time.Time
	// Window bounds |now - iat|.
	Window time.Duration
}

// HolderKey reads cnf.jwk: a P-256 key (ES256) or an RFC 9964 ML-DSA-65 key.
func HolderKey(c *Credential) (jose.JWK, error) {
	cnf, ok := c.Claims["cnf"].(map[string]any)
	if !ok {
		return jose.JWK{}, errors.New("sdjwt: no cnf")
	}
	raw, err := json.Marshal(cnf["jwk"])
	if err != nil {
		return jose.JWK{}, err
	}
	var j jose.JWK
	if err := json.Unmarshal(raw, &j); err != nil {
		return jose.JWK{}, errors.New("sdjwt: cnf.jwk is malformed")
	}
	switch {
	case j.Kty == "EC" && j.Crv == "P-256":
	case j.Kty == "AKP" && j.Alg == jose.AlgMLDSA65:
	default:
		return jose.JWK{}, errors.New("sdjwt: the holder key is neither P-256 nor ML-DSA-65")
	}
	return j, nil
}

// VerifyKB checks the credential's key-binding JWT: typ kb+jwt, signed by the
// cnf key with the algorithm its type fixes, aud, nonce, iat in the window,
// and sd_hash over exactly the presented disclosures.
func VerifyKB(c *Credential, want KBCheck) error {
	if c.KBJWT == "" {
		return errors.New("sdjwt: no key-binding JWT")
	}
	j, err := HolderKey(c)
	if err != nil {
		return err
	}
	pub, err := j.Public()
	if err != nil {
		return err
	}
	var kb struct {
		Iat    json.Number `json:"iat"`
		Aud    any         `json:"aud"`
		Nonce  string      `json:"nonce"`
		SDHash string      `json:"sd_hash"`
	}
	p, err := jose.VerifyWith(c.KBJWT, pub, TypKB, &kb)
	if err != nil {
		return err
	}
	if p.Header.Alg == "none" {
		return errors.New("sdjwt: alg none")
	}
	aud, ok := kb.Aud.(string)
	if !ok || aud == "" || aud != want.Aud {
		return errors.New("sdjwt: the key-binding JWT is for another audience")
	}
	if kb.Nonce == "" || kb.Nonce != want.Nonce {
		return errors.New("sdjwt: the key-binding JWT has another nonce")
	}
	iat, err := kb.Iat.Int64()
	if err != nil {
		return errors.New("sdjwt: iat is not an integer")
	}
	d := want.Now.Sub(time.Unix(iat, 0))
	if d < -want.Window || d > want.Window {
		return errors.New("sdjwt: the key-binding JWT is outside its time window")
	}
	h := sha256.Sum256([]byte(c.SDHashInput))
	if kb.SDHash != jose.B64(h[:]) {
		return errors.New("sdjwt: sd_hash does not cover the presented disclosures")
	}
	return nil
}

// Expect is what every verified SD-JWT must state. Verify always checks it,
// so no caller can forget the validity claims.
type Expect struct {
	Iss  string
	Vct  string
	Now  time.Time
	Skew time.Duration
	// Status requires the Token Status List claim (draft-ietf-oauth-status-list
	// section 6.2): status.status_list = {idx: non-negative integer, uri:
	// https URL}. The lookup itself stays with the caller (StatusRef).
	Status bool
}

func claimInt(claims map[string]any, name string) (int64, bool, error) {
	v, ok := claims[name]
	if !ok {
		return 0, false, nil
	}
	n, isNum := v.(json.Number)
	if !isNum {
		return 0, true, fmt.Errorf("sdjwt: %s is not a number", name)
	}
	i, err := n.Int64()
	if err != nil {
		return 0, true, fmt.Errorf("sdjwt: %s is not an integer", name)
	}
	return i, true, nil
}

func checkClaims(claims map[string]any, want Expect) error {
	if want.Iss == "" || want.Vct == "" || want.Now.IsZero() {
		return errors.New("sdjwt: incomplete expectation")
	}
	if iss, _ := claims["iss"].(string); iss != want.Iss {
		return errors.New("sdjwt: another issuer")
	}
	if vct, _ := claims["vct"].(string); vct != want.Vct {
		return errors.New("sdjwt: another credential type")
	}
	now := want.Now.Unix()
	skew := int64(want.Skew / time.Second)
	exp, ok, err := claimInt(claims, "exp")
	if err != nil {
		return err
	}
	if !ok || exp <= now-skew {
		return errors.New("sdjwt: missing or past exp")
	}
	if nbf, ok, err := claimInt(claims, "nbf"); err != nil {
		return err
	} else if ok && nbf > now+skew {
		return errors.New("sdjwt: not yet valid")
	}
	if iat, ok, err := claimInt(claims, "iat"); err != nil {
		return err
	} else if ok && iat > now+skew {
		return errors.New("sdjwt: iat in the future")
	}
	if want.Status {
		outer, ok := claims["status"].(map[string]any)
		if !ok {
			return errors.New("sdjwt: no status")
		}
		st, ok := outer["status_list"].(map[string]any)
		if !ok {
			return errors.New("sdjwt: no status_list in status")
		}
		if _, ok, err := claimInt(st, "idx"); err != nil || !ok {
			return errors.New("sdjwt: status idx is not an integer")
		}
		if idx, _, _ := claimInt(st, "idx"); idx < 0 {
			return errors.New("sdjwt: status idx is negative")
		}
		uri, _ := st["uri"].(string)
		if !strings.HasPrefix(uri, "https://") || len(uri) <= len("https://") {
			return errors.New("sdjwt: status uri is not https")
		}
	}
	return nil
}

// noNestedSD refuses selective-disclosure markers below the top level:
// issuance is top-level only, so a nested _sd, _sd_alg or {"...": ...} array
// element could only reach a consumer raw.
func noNestedSD(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if k == "_sd" || k == "_sd_alg" || k == "..." {
				return errors.New("sdjwt: a nested selective-disclosure marker")
			}
			if err := noNestedSD(e); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := noNestedSD(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// StatusRef returns a verified credential's status list reference.
func StatusRef(c *Credential) (idx int64, uri string, err error) {
	outer, _ := c.Claims["status"].(map[string]any)
	st, _ := outer["status_list"].(map[string]any)
	if st == nil {
		return 0, "", errors.New("sdjwt: no status_list")
	}
	i, ok, err := claimInt(st, "idx")
	if err != nil || !ok || i < 0 {
		return 0, "", errors.New("sdjwt: bad status idx")
	}
	uri, _ = st["uri"].(string)
	if !strings.HasPrefix(uri, "https://") {
		return 0, "", errors.New("sdjwt: status uri is not https")
	}
	return i, uri, nil
}
