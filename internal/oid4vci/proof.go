// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package oid4vci holds the issuer side of OpenID for Verifiable Credential
// Issuance 1.0 that the verifier needs: c_nonces and the JWT proofs of
// possession a wallet sends for each new holder key.
package oid4vci

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// TypProof is the proof JWT's typ (OpenID4VCI 1.0, appendix F.1).
const TypProof = "openid4vci-proof+jwt"

// NonceValidity is how long a c_nonce is accepted: the wallet signs proofs
// inside a Face ID it is already giving and sends them later, at random
// times, within this window (F5 section 3).
const NonceValidity = 24 * time.Hour

// ErrInvalidNonce maps to OpenID4VCI's invalid_nonce error, which the wallet
// treats as "make a new key", never as a refusal.
var ErrInvalidNonce = errors.New("invalid_nonce")

// Nonces issues and checks c_nonces without server state: a nonce is
// expiry (8 bytes) || 16 random bytes || HMAC-SHA256 over both, so every
// instance holding the same key accepts it.
type Nonces struct {
	Key [32]byte
	Now func() time.Time
}

func (n *Nonces) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func (n *Nonces) tag(body []byte) []byte {
	m := hmac.New(sha256.New, n.Key[:])
	m.Write([]byte("privasys-verifier-cnonce-v1"))
	m.Write([]byte{0})
	m.Write(body)
	return m.Sum(nil)
}

// New returns a fresh c_nonce.
func (n *Nonces) New() (string, error) {
	body := make([]byte, 24)
	binary.BigEndian.PutUint64(body, uint64(n.now().Add(NonceValidity).Unix()))
	if _, err := rand.Read(body[8:]); err != nil {
		return "", err
	}
	return jose.B64(append(body, n.tag(body)...)), nil
}

// Check accepts a nonce this issuer made that has not expired.
func (n *Nonces) Check(nonce string) error {
	raw, err := jose.UnB64(nonce)
	if err != nil || len(raw) != 24+sha256.Size {
		return ErrInvalidNonce
	}
	if !hmac.Equal(raw[24:], n.tag(raw[:24])) {
		return ErrInvalidNonce
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), 0)
	if !n.now().Before(exp) {
		return ErrInvalidNonce
	}
	return nil
}

// ProofCheck is what a proof of possession must match.
type ProofCheck struct {
	// Aud is the credential issuer identifier.
	Aud    string
	Nonces *Nonces
	Now    time.Time
	// Window bounds |now - iat|. Proofs are sent up to NonceValidity after
	// signing, so iat may be that old; it must never be in the future.
	Skew time.Duration
}

// HolderKey is the key a proof proved: its JWK and JOSE algorithm.
type HolderKey struct {
	JWK jose.JWK
	Alg string
}

// CheckProof verifies one proof JWT: typ openid4vci-proof+jwt, the holder
// key in the header's jwk (P-256 with ES256, or ML-DSA-65 with ML-DSA-65,
// nothing else), no kid or x5c, signed by that key, aud the issuer, a
// valid c_nonce, iat not in the future and not older than the nonce window.
func CheckProof(token string, want ProofCheck) (*HolderKey, error) {
	p, err := jose.Parse(token)
	if err != nil {
		return nil, err
	}
	hb, err := jose.UnB64(splitFirst(token))
	if err != nil {
		return nil, err
	}
	if err := jose.StrictJSON(hb); err != nil {
		return nil, err
	}
	var hdr struct {
		Alg  string          `json:"alg"`
		Typ  string          `json:"typ"`
		JWK  json.RawMessage `json:"jwk"`
		Kid  string          `json:"kid"`
		X5c  json.RawMessage `json:"x5c"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, errors.New("oid4vci: header is not JSON")
	}
	if hdr.Typ != TypProof {
		return nil, errors.New("oid4vci: not a proof JWT")
	}
	if hdr.Kid != "" || len(hdr.X5c) > 0 || len(hdr.Crit) > 0 || len(hdr.JWK) == 0 {
		return nil, errors.New("oid4vci: the proof must carry the holder key as jwk, and nothing else")
	}
	var j jose.JWK
	if err := json.Unmarshal(hdr.JWK, &j); err != nil {
		return nil, errors.New("oid4vci: jwk is malformed")
	}
	switch {
	case j.Kty == "EC" && j.Crv == "P-256" && hdr.Alg == jose.AlgES256:
	case j.Kty == "AKP" && j.Alg == jose.AlgMLDSA65 && hdr.Alg == jose.AlgMLDSA65:
	default:
		return nil, errors.New("oid4vci: the holder key must be P-256 with ES256 or ML-DSA-65")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(hdr.JWK, &members); err != nil {
		return nil, errors.New("oid4vci: jwk is malformed")
	}
	if _, priv := members["d"]; priv {
		return nil, errors.New("oid4vci: the jwk holds a private key")
	}
	if _, priv := members["priv"]; priv {
		return nil, errors.New("oid4vci: the jwk holds a private key")
	}
	pub, err := j.Public()
	if err != nil {
		return nil, err
	}
	if err := jose.StrictJSON(p.Payload); err != nil {
		return nil, err
	}
	var c struct {
		Aud   any         `json:"aud"`
		Iat   json.Number `json:"iat"`
		Nonce string      `json:"nonce"`
	}
	if _, err := jose.VerifyWith(token, pub, TypProof, &c); err != nil {
		return nil, err
	}
	if aud, ok := c.Aud.(string); !ok || aud != want.Aud {
		return nil, errors.New("oid4vci: the proof is for another issuer")
	}
	iat, err := c.Iat.Int64()
	if err != nil {
		return nil, errors.New("oid4vci: iat is not an integer")
	}
	at := time.Unix(iat, 0)
	if at.After(want.Now.Add(want.Skew)) || at.Before(want.Now.Add(-NonceValidity-want.Skew)) {
		return nil, errors.New("oid4vci: iat is outside the nonce window")
	}
	if want.Nonces == nil {
		return nil, errors.New("oid4vci: no nonce checker")
	}
	if err := want.Nonces.Check(c.Nonce); err != nil {
		return nil, err
	}
	pubJWK := j
	pubJWK.Kid, pubJWK.Use = "", ""
	return &HolderKey{JWK: pubJWK, Alg: hdr.Alg}, nil
}

func splitFirst(token string) string {
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			return token[:i]
		}
	}
	return token
}
