// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/lifetime"
	"github.com/Privasys/container-app-attribute-verifier/internal/ratelimit"
)

// PoolSize is the most proofs (so new holder keys) one request may carry:
// the wallet's pre-issued pool (F5 section 3).
const PoolSize = 3

// DailyCap is the most credentials one source proof may yield in 24 hours
// on one instance (Security, F5 section 3). Anti-abuse only: it is held in
// memory, resets on restart and multiplies by the number of instances; the
// verifier keeps no state apart from its keys (F5 decision 18).
const DailyCap = 20

// Errors the endpoint maps to OpenID4VCI error codes.
var (
	ErrTooManyProofs = errors.New("invalid_proof: more proofs than the pool size")
	ErrSameKey       = errors.New("invalid_proof: two proofs for one key")
	ErrCap           = errors.New("credential_request_denied: this source has reached its daily credential limit")
)

// Source is a source-check proof the server has already verified, with the
// device binding and WIA checks done.
type Source struct {
	// JTI identifies the source proof; it keys the in-memory daily cap.
	JTI        string
	Attributes map[string]Attribute
	// DocExpiry is the ID document's own expiry, required when any
	// attribute comes from a document. The lifetime itself is never taken
	// from the caller: Issue reads it from the lifetime table.
	DocExpiry time.Time
	// NotAfter is the source proof's exp, which caps every credential.
	NotAfter time.Time
}

// KeyAttestor checks a holder key's hardware attestation (Android key
// attestation with the challenge SHA-256(c_nonce), or privasys.id's iOS
// statement over the key hash and c_nonce).
type KeyAttestor interface {
	Check(key HolderKey, nonce string, attestation json.RawMessage) error
}

// Issuer issues credentials against verified sources.
type Issuer struct {
	Iss     string
	Vct     string
	Signers []jose.RawSigner
	Nonces  *Nonces
	Attest  KeyAttestor
	// Cap counts credentials per source proof, DailyCap per 24 hours, in
	// memory. Nil: a fresh limiter on first use.
	Cap  *ratelimit.Limiter
	Now  func() time.Time
	Skew time.Duration
}

func (is *Issuer) capLimiter() *ratelimit.Limiter {
	if is.Cap == nil {
		is.Cap = &ratelimit.Limiter{Max: DailyCap, Window: 24 * time.Hour, Now: is.Now}
	}
	return is.Cap
}

// ProofWithAttestation is one requested credential: a proof JWT and the
// key's hardware attestation.
type ProofWithAttestation struct {
	JWT         string
	Attestation json.RawMessage
}

// Issue checks every proof, applies the guards, and issues one credential
// per proof. Nothing is issued unless every proof passes, and nothing is
// written anywhere.
func (is *Issuer) Issue(src Source, proofs []ProofWithAttestation) ([]json.RawMessage, error) {
	if len(proofs) == 0 {
		return nil, errors.New("invalid_proof: no proof")
	}
	if len(proofs) > PoolSize {
		return nil, ErrTooManyProofs
	}
	names := make([]string, 0, len(src.Attributes))
	for a := range src.Attributes {
		names = append(names, a)
	}
	life, err := lifetime.Check(names, src.DocExpiry)
	if err != nil {
		return nil, err
	}
	now := is.Now()
	keys := make([]HolderKey, 0, len(proofs))
	seen := map[string]bool{}
	for _, p := range proofs {
		hk, err := CheckProof(p.JWT, ProofCheck{Aud: is.Iss, Nonces: is.Nonces, Now: now, Skew: is.Skew})
		if err != nil {
			return nil, fmt.Errorf("invalid_proof: %w", err)
		}
		tp, err := hk.JWK.Thumbprint()
		if err != nil {
			return nil, fmt.Errorf("invalid_proof: %w", err)
		}
		if seen[tp] {
			return nil, ErrSameKey
		}
		seen[tp] = true
		nonce, err := proofNonce(p.JWT)
		if err != nil {
			return nil, fmt.Errorf("invalid_proof: %w", err)
		}
		if err := is.Attest.Check(*hk, nonce, p.Attestation); err != nil {
			return nil, fmt.Errorf("invalid_proof: key attestation: %w", err)
		}
		keys = append(keys, *hk)
	}
	if ok, _ := is.capLimiter().AllowN(src.JTI, len(keys)); !ok {
		return nil, ErrCap
	}
	out := make([]json.RawMessage, 0, len(keys))
	for _, hk := range keys {
		g, err := Build(Spec{
			Iss: is.Iss, Vct: is.Vct, Holder: hk, Attributes: src.Attributes,
			Lifetime: life, DocExpiry: src.DocExpiry, NotAfter: src.NotAfter, Now: now,
		}, is.Signers)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(g)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, nil
}

func proofNonce(token string) (string, error) {
	p, err := jose.Parse(token)
	if err != nil {
		return "", err
	}
	var c struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(p.Payload, &c); err != nil {
		return "", err
	}
	return c.Nonce, nil
}
