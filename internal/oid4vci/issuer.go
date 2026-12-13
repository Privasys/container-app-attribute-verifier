// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/lifetime"
	"github.com/Privasys/container-app-attribute-verifier/internal/receipts"
)

// PoolSize is the most proofs (so new holder keys) one request may carry:
// the wallet's pre-issued pool (F5 section 3).
const PoolSize = 3

// DailyCap is the most credentials one source proof may yield in 24 hours
// (Security, F5 section 3), so no one source can fill the status lists.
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
	// JTI identifies the source proof; it is recorded against each status
	// index (never anything about an app) so the source's credentials can be
	// revoked together.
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

// StatusAllocator hands out status list indices; Allocate must have made
// the allocation durable (anchored) before it returns.
type StatusAllocator interface {
	Allocate() (idx int, uri string, err error)
	// Revoke marks an allocated index invalid, durably.
	Revoke(idx int, uri string) error
}

// IssuanceRecord counts and records issuance per source proof.
type IssuanceRecord interface {
	// CountSince is how many credentials jti yielded since t.
	CountSince(jti string, t time.Time) (int, error)
	// Record notes one issued credential: its status index and source.
	Record(jti string, idx int, uri string, at time.Time) error
}

// ReceiptLog appends credentials to the issuance log.
type ReceiptLog interface {
	Append(digest [32]byte) (int64, error)
}

// Issuer issues credentials against verified sources.
type Issuer struct {
	Iss     string
	Vct     string
	Signers []jose.RawSigner
	Nonces  *Nonces
	Attest  KeyAttestor
	Status  StatusAllocator
	Record  IssuanceRecord
	Log     ReceiptLog
	Now     func() time.Time
	Skew    time.Duration

	// locks serialises count-then-record per source within this instance.
	// Across instances the cap can overshoot by at most (instances - 1) x
	// PoolSize per 24 h; it is anti-abuse, so that bound is accepted.
	// A fixed set of striped locks, chosen by a hash of the jti, so a flood of
	// distinct sources cannot grow memory. Two sources may share a stripe;
	// that only serialises them.
	locks [lockStripes]sync.Mutex
}

const lockStripes = 256

func (is *Issuer) lockFor(jti string) *sync.Mutex {
	h := sha256.Sum256([]byte(jti))
	return &is.locks[h[0]]
}

// ProofWithAttestation is one requested credential: a proof JWT and the
// key's hardware attestation.
type ProofWithAttestation struct {
	JWT         string
	Attestation json.RawMessage
}

// Issue checks every proof, applies the guards, and issues one credential
// per proof. Nothing is issued unless every proof passes. Each credential
// is logged before it is returned.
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
	l := is.lockFor(src.JTI)
	l.Lock()
	defer l.Unlock()
	n, err := is.Record.CountSince(src.JTI, now.Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	if n+len(keys) > DailyCap {
		return nil, ErrCap
	}
	out := make([]json.RawMessage, 0, len(keys))
	// Indices allocated for credentials that never leave are revoked, so the
	// status list never shows them as live.
	type alloc struct {
		idx int
		uri string
	}
	var allocated []alloc
	ok := false
	defer func() {
		if !ok {
			for _, a := range allocated {
				_ = is.Status.Revoke(a.idx, a.uri)
			}
		}
	}()
	for _, hk := range keys {
		idx, uri, err := is.Status.Allocate()
		if err != nil {
			return nil, err
		}
		allocated = append(allocated, alloc{idx, uri})
		g, err := Build(Spec{
			Iss: is.Iss, Vct: is.Vct, Holder: hk, Attributes: src.Attributes,
			Lifetime: life, DocExpiry: src.DocExpiry, NotAfter: src.NotAfter,
			StatusIdx: idx, StatusURI: uri, Now: now,
		}, is.Signers)
		if err != nil {
			return nil, err
		}
		compact := g.Signatures[0].Protected + "." + g.Payload + "." + g.Signatures[0].Signature
		if _, err := is.Log.Append(receipts.Digest(compact)); err != nil {
			return nil, fmt.Errorf("oid4vci: the receipt log refused: %w", err)
		}
		if err := is.Record.Record(src.JTI, idx, uri, now); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(g)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	ok = true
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
