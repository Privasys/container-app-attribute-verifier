// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package owner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// Approver is how the owner's approvals reach this binary: privasys.id's
// operation-bound step-up tokens (the vault-approval token), for this
// profile's platform audience, signed by one of privasys.id's token keys.
// The keys are compiled, never configured, for the same reason as the owner:
// whoever chooses the root chooses who approves.
type Approver struct {
	Audience string
	Keys     map[string]*ecdsa.PublicKey // by kid
}

type approverFileT struct {
	Audience string     `json:"audience"`
	Keys     []jose.JWK `json:"keys"`
}

// ParseApprover reads an approver file strictly: a platform audience and
// one or two ES256 P-256 keys (current, and the next during a rotation),
// each kid being privasys.id's: base64url of the first 8 bytes of
// SHA-256(SPKI DER).
func ParseApprover(raw []byte) (Approver, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f approverFileT
	if err := dec.Decode(&f); err != nil {
		return Approver{}, fmt.Errorf("owner: approver: %w", err)
	}
	if dec.More() {
		return Approver{}, errors.New("owner: approver: trailing data")
	}
	if f.Audience != "privasys-platform" && f.Audience != "privasys-platform-test" {
		return Approver{}, fmt.Errorf("owner: approver: %q is not a platform audience", f.Audience)
	}
	if len(f.Keys) < 1 || len(f.Keys) > 2 {
		return Approver{}, errors.New("owner: approver: one or two keys")
	}
	a := Approver{Audience: f.Audience, Keys: map[string]*ecdsa.PublicKey{}}
	for _, k := range f.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || k.Alg != "ES256" {
			return Approver{}, errors.New("owner: approver: keys are ES256 P-256")
		}
		pub, err := k.Public()
		if err != nil {
			return Approver{}, fmt.Errorf("owner: approver: %w", err)
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return Approver{}, errors.New("owner: approver: not an EC key")
		}
		spki, err := x509.MarshalPKIXPublicKey(ec)
		if err != nil {
			return Approver{}, err
		}
		h := sha256.Sum256(spki)
		if jose.B64(h[:8]) != k.Kid {
			return Approver{}, fmt.Errorf("owner: approver: kid %q is not the key's", k.Kid)
		}
		if _, dup := a.Keys[k.Kid]; dup {
			return Approver{}, errors.New("owner: approver: a key twice")
		}
		a.Keys[k.Kid] = ec
	}
	return a, nil
}

// CompiledApprover returns this binary's approver. It panics on a malformed
// file, which the package tests rule out for both files.
func CompiledApprover() Approver {
	a, err := ParseApprover(approverFile)
	if err != nil {
		panic(err)
	}
	return a
}
