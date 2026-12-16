// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/Privasys/container-app-attribute-verifier/internal/envelope"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// The key-derivation labels, registered in the signature profile's
// "Key-derivation labels" table. Changing one changes the key it names.
const (
	LabelES256   = "privasys-verifier-es256-v1"
	LabelMLDSA65 = "privasys-verifier-mldsa65-v1"
	LabelCNonce  = "privasys-verifier-cnonce-v1"
	// LabelToken derives the P-256 key that signs the tokens this verifier
	// issues and checks itself (challenges, mail-code tokens), with a retry
	// counter like LabelES256. Never published.
	LabelToken = "privasys-verifier-token-v1"
	// LabelMailCode derives the HMAC key of the mail-code commitments.
	LabelMailCode = "privasys-verifier-mailcode-v1"
	maxES256Tries = 255
)

// Mac is one HMAC-SHA256 under the vault-held derivation key. The key never
// leaves the vault: each call is one vault Mac operation.
type Mac func(msg []byte) ([]byte, error)

// expand32 is the first 32-byte block of HKDF-Expand (RFC 5869 section 2.3)
// with the vault key as the PRK: T(1) = HMAC(PRK, info || 0x01). No Extract
// step: the vault key is already a uniformly random 32-byte key.
func expand32(mac Mac, info []byte) ([]byte, error) {
	msg := make([]byte, 0, len(info)+1)
	msg = append(msg, info...)
	msg = append(msg, 0x01)
	out, err := mac(msg)
	if err != nil {
		return nil, err
	}
	if len(out) != sha256.Size {
		return nil, fmt.Errorf("keys: the vault Mac returned %d bytes, want 32", len(out))
	}
	return out, nil
}

// es256Info is label || 0x00 || counter.
func es256Info(counter byte) []byte { return retryInfo(LabelES256, counter) }

// retryInfo is label || 0x00 || counter, for keys derived with a retry.
func retryInfo(label string, counter byte) []byte {
	return append(append([]byte(label), 0x00), counter)
}

// testForceRetries, when above zero, makes the first that many P-256
// candidates count as out of range, so the retry path has a known-answer
// vector. Tests only.
var testForceRetries int

// DeriveES256 derives the P-256 signing key. Each candidate is handed to the
// library's own import (ecdsa.ParseRawPrivateKey), which refuses zero and
// values not below the group order; on a refusal the counter goes up, and
// derivation fails after 255 tries. No reduction of ours.
func DeriveES256(mac Mac) (*ecdsa.PrivateKey, error) { return deriveP256(mac, LabelES256) }

// deriveP256 is DeriveES256's method under any label.
func deriveP256(mac Mac, label string) (*ecdsa.PrivateKey, error) {
	for c := 0; c < maxES256Tries; c++ {
		cand, err := expand32(mac, retryInfo(label, byte(c)))
		if err != nil {
			return nil, err
		}
		if c < testForceRetries {
			continue
		}
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), cand)
		if err == nil {
			return key, nil
		}
	}
	return nil, errors.New("keys: no P-256 key in 255 tries")
}

// DeriveMLDSA65 derives the ML-DSA-65 signing key from a 32-byte seed.
func DeriveMLDSA65(mac Mac) (*mldsa.PrivateKey, error) {
	seed, err := expand32(mac, []byte(LabelMLDSA65))
	if err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

// Pair is the verifier's two signing keys, derived from one vault key, so a
// lost volume, a restore and several instances all give the same keys.
type Pair struct {
	ES256 *Signer
	MLDSA *MLDSASigner
}

// MLDSASigner is the verifier's ML-DSA-65 key.
type MLDSASigner struct {
	Key *mldsa.PrivateKey
	// Kid is base64url(SHA-256(raw public key)), the value attested at OID
	// 5.4.4 (1,952 bytes for ML-DSA-65; no SPKI wrapping).
	Kid  string
	Gate func() error
}

// RawSHA256 is SHA-256 of the raw public key: the value attested at 5.4.4.
func (s *MLDSASigner) RawSHA256() []byte {
	h := sha256.Sum256(s.Key.PublicKey().Bytes())
	return h[:]
}

// Public is the RFC 9964 public JWK: kty AKP, alg ML-DSA-65, pub.
func (s *MLDSASigner) Public() jose.JWK {
	return jose.JWK{Kty: "AKP", Alg: "ML-DSA-65", Pub: jose.B64(s.Key.PublicKey().Bytes()), Kid: s.Kid, Use: "sig"}
}

// DerivePair derives both keys through mac.
func DerivePair(mac Mac) (*Pair, error) {
	ek, err := DeriveES256(mac)
	if err != nil {
		return nil, err
	}
	mk, err := DeriveMLDSA65(mac)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&ek.PublicKey)
	if err != nil {
		return nil, err
	}
	eh := sha256.Sum256(der)
	mh := sha256.Sum256(mk.PublicKey().Bytes())
	return &Pair{
		ES256: &Signer{Key: ek, Kid: jose.B64(eh[:])},
		MLDSA: &MLDSASigner{Key: mk, Kid: jose.B64(mh[:])},
	}, nil
}

// rawSigner adapts a verifier key to jose.RawSigner. Its gate runs before
// every signature and must be set.
type rawSigner struct {
	kid, alg string
	gate     func() error
	sign     func([]byte) ([]byte, error)
}

func (r rawSigner) Kid() string { return r.kid }
func (r rawSigner) Alg() string { return r.alg }
func (r rawSigner) SignRaw(input []byte) ([]byte, error) {
	// Fail closed: a key with no gate never signs, so a forgotten wiring
	// cannot sign without the attested-key check.
	if r.gate == nil {
		return nil, errors.New("keys: no gate")
	}
	if err := r.gate(); err != nil {
		return nil, err
	}
	return r.sign(input)
}

// Raw is the ES256 key as a jose.RawSigner (low-s signatures).
func (s *Signer) Raw() jose.RawSigner {
	return rawSigner{kid: s.Kid, alg: jose.AlgES256, gate: s.Gate, sign: func(in []byte) ([]byte, error) { return jose.SignES256Raw(s.Key, in) }}
}

// Raw is the ML-DSA-65 key as a jose.RawSigner: pure ML-DSA, empty context.
func (s *MLDSASigner) Raw() jose.RawSigner {
	return rawSigner{kid: s.Kid, alg: jose.AlgMLDSA65, gate: s.Gate, sign: func(in []byte) ([]byte, error) { return s.Key.Sign(nil, in, nil) }}
}

// Signers is the pair in signing order: ES256 first, so its signature
// carries the disclosures (RFC 9901 section 8.3), then ML-DSA-65.
func (p *Pair) Signers() []jose.RawSigner { return []jose.RawSigner{p.ES256.Raw(), p.MLDSA.Raw()} }

// Pinned is the pair as a relying party pins it.
func (p *Pair) Pinned() []jose.PinnedKey {
	return []jose.PinnedKey{
		{Kid: p.ES256.Kid, Alg: jose.AlgES256, Key: &p.ES256.Key.PublicKey},
		{Kid: p.MLDSA.Kid, Alg: jose.AlgMLDSA65, Key: p.MLDSA.Key.PublicKey()},
	}
}

// envSigner adapts a verifier key to envelope.Signer (the archive's signed
// records). Its gate must be set, as for rawSigner.
type envSigner struct{ r rawSigner }

func (e envSigner) Alg() string {
	if e.r.alg == jose.AlgES256 {
		return envelope.AlgES256
	}
	return envelope.AlgMLDSA65
}
func (e envSigner) Kid() string                     { return e.r.kid }
func (e envSigner) Sign(msg []byte) ([]byte, error) { return e.r.SignRaw(msg) }

// EnvelopeSigners is the pair as envelope signers, with the envelope's hex
// kids (SPKI hash for ES256, raw-key hash for ML-DSA-65).
func (p *Pair) EnvelopeSigners() []envelope.Signer {
	es := p.ES256.Raw().(rawSigner)
	es.kid = envelope.KidES256(&p.ES256.Key.PublicKey)
	ml := p.MLDSA.Raw().(rawSigner)
	ml.kid = envelope.KidMLDSA65(p.MLDSA.Key.PublicKey())
	return []envelope.Signer{envSigner{es}, envSigner{ml}}
}

// EnvelopeKeys is the pair as envelope pin keys.
func (p *Pair) EnvelopeKeys() []envelope.Key {
	return []envelope.Key{
		{Alg: envelope.AlgES256, ES256: &p.ES256.Key.PublicKey},
		{Alg: envelope.AlgMLDSA65, MLDSA: p.MLDSA.Key.PublicKey()},
	}
}

// DeriveNonceKey derives the c_nonce HMAC key, kept apart from the signing
// pair under its own label, so every instance shares it and it survives a
// lost volume.
func DeriveNonceKey(mac Mac) ([32]byte, error) {
	var out [32]byte
	k, err := expand32(mac, []byte(LabelCNonce))
	if err != nil {
		return out, err
	}
	copy(out[:], k)
	return out, nil
}

// DeriveTokenSigner derives the key of the tokens this verifier issues and
// checks itself (challenges, mail-code tokens) from the vault key, so no
// secret of the verifier lives on its volume (Security, F5 draft 8). It has
// no gate: it is never published and signs nothing anyone else verifies.
func DeriveTokenSigner(mac Mac) (*Signer, error) {
	k, err := deriveP256(mac, LabelToken)
	if err != nil {
		return nil, err
	}
	kid, err := kidOf(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Signer{Key: k, Kid: kid}, nil
}

// DeriveMailKey derives the mail-code commitment key from the vault key.
func DeriveMailKey(mac Mac) ([32]byte, error) {
	var out [32]byte
	k, err := expand32(mac, []byte(LabelMailCode))
	if err != nil {
		return out, err
	}
	copy(out[:], k)
	return out, nil
}
