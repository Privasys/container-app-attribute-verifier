// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package vaultstore puts the verifier's one vault-held key behind keys.Mac:
// one HMAC-SHA256 under the vault-held derivation key, asked of two vault
// members that must agree (F5 section 2). The verifier keeps nothing else in
// the vault (F5 decision 18).
//
// It holds no vault client of its own. The binding to enclave-vaults-client
// (RA-TLS through the manager's EgressIdentity, members checked against the
// compiled pins) supplies a MacMember per member.
package vaultstore

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

// Timeout bounds every single vault call.
const Timeout = 15 * time.Second

// MacMember is one vault member's Mac under the derivation key.
type MacMember interface {
	Mac(ctx context.Context, handle string, msg []byte) ([]byte, error)
}

// ErrMacDisagree means two members gave different answers for the same
// message: they do not hold the same key under the handle. The verifier
// must not start, since its signing keys would depend on which member
// answered.
var ErrMacDisagree = errors.New("vaultstore: two vault members disagree on the derivation key")

// AgreeingMac returns a keys.Mac that asks members in order until two have
// answered, and accepts the answer only when both are 32 bytes and equal. A
// member that fails is skipped; a disagreement stops at once, with no
// further members asked, so a single member holding another key under the
// handle can never decide the verifier's keys.
func AgreeingMac(members []MacMember, handle string) (keys.Mac, error) {
	if len(members) < 2 {
		return nil, fmt.Errorf("vaultstore: %d vault members, at least 2 needed for the derivation key", len(members))
	}
	if handle == "" {
		return nil, errors.New("vaultstore: no derivation key handle")
	}
	return func(msg []byte) ([]byte, error) {
		var first []byte
		firstAt := -1
		var errs []error
		for i, m := range members {
			ctx, cancel := context.WithTimeout(context.Background(), Timeout)
			out, err := m.Mac(ctx, handle, msg)
			cancel()
			if err == nil && len(out) != sha256.Size {
				err = fmt.Errorf("%d bytes, want %d", len(out), sha256.Size)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("member %d: %w", i, err))
				continue
			}
			if first == nil {
				first, firstAt = out, i
				continue
			}
			if subtle.ConstantTimeCompare(first, out) != 1 {
				return nil, fmt.Errorf("%w: members %d and %d", ErrMacDisagree, firstAt, i)
			}
			return first, nil
		}
		return nil, fmt.Errorf("vaultstore: fewer than 2 vault members answered the Mac: %w", errors.Join(errs...))
	}, nil
}
