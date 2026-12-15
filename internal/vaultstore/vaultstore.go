// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package vaultstore puts the verifier's two vault-held pieces behind the
// interfaces the rest of the code already uses (F5 sections 5 and 7):
//
//   - keys.Mac, one HMAC-SHA256 under the vault-held derivation key, asked of
//     two vault members that must agree;
//   - anchor.Anchor, the (version, hash) of each piece of state, kept by a
//     quorum of vault members the host cannot roll back.
//
// It holds no vault client of its own. The binding to enclave-vaults-client
// (RA-TLS through the manager's EgressIdentity, members checked against the
// compiled pins) supplies a MacMember per member and one Quorum, and maps the
// client's errors onto the ones named here.
package vaultstore

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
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

// Quorum is the vault client's anchor calls across the member set. Errors
// the binding must return: ErrQuorumConflict when members disagree at the
// highest version, ErrQuorumUnsynced when too few hold a synced anchor and
// ErrQuorumMismatch when the quorum is not at (from, prev).
type Quorum interface {
	AnchorLoad(ctx context.Context, handle string) (version uint64, hash [32]byte, ok bool, err error)
	AnchorAdvance(ctx context.Context, handle string, from uint64, prev, next [32]byte) error
}

// The binding's errors, mapped onto the anchor package's below.
var (
	ErrQuorumConflict = errors.New("vaultstore: anchor_conflict")
	ErrQuorumUnsynced = errors.New("vaultstore: anchor_unsynced")
	ErrQuorumMismatch = errors.New("vaultstore: anchor_mismatch")
)

// nameRE is the form of every anchor name the verifier uses
// (status-<instance>, receipts-<instance>, issuance-<instance>): the name
// becomes the last segment of a vault handle, so nothing else may reach it.
var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// appIDRE is the 32 lowercase hex characters of the verifier's app id.
var appIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Anchor is anchor.Anchor over a Quorum. Handles are
// apps.privasys.org/<app-id-hex>/anchors/<name>.
type Anchor struct {
	q      Quorum
	prefix string
}

// NewAnchor returns the vault anchor for the app id (32 lowercase hex).
func NewAnchor(q Quorum, appIDHex string) (*Anchor, error) {
	if q == nil {
		return nil, errors.New("vaultstore: no anchor quorum")
	}
	if !appIDRE.MatchString(appIDHex) {
		return nil, fmt.Errorf("vaultstore: app id %q is not 32 lowercase hex characters", appIDHex)
	}
	return &Anchor{q: q, prefix: "apps.privasys.org/" + appIDHex + "/anchors/"}, nil
}

// Handle returns the vault handle of an anchor name.
func (a *Anchor) Handle(name string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("vaultstore: bad anchor name %q", name)
	}
	return a.prefix + name, nil
}

// mapErr turns the binding's errors into the anchor package's. An unsynced
// quorum is a conflict too, so every caller fails closed and alerts.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrQuorumUnsynced):
		return fmt.Errorf("%w (%w): %v", anchor.ErrConflict, anchor.ErrUnsynced, err)
	case errors.Is(err, ErrQuorumConflict):
		return fmt.Errorf("%w: %v", anchor.ErrConflict, err)
	case errors.Is(err, ErrQuorumMismatch):
		return fmt.Errorf("%w: %v", anchor.ErrMismatch, err)
	}
	return err
}

// Load implements anchor.Anchor.
func (a *Anchor) Load(name string) (uint64, [32]byte, bool, error) {
	h, err := a.Handle(name)
	if err != nil {
		return 0, [32]byte{}, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	v, hash, ok, err := a.q.AnchorLoad(ctx, h)
	if err != nil {
		return 0, [32]byte{}, false, mapErr(err)
	}
	if !ok {
		if v != 0 || hash != ([32]byte{}) {
			return 0, [32]byte{}, false, fmt.Errorf("%w: the vault reports nothing anchored at version %d", anchor.ErrConflict, v)
		}
		return 0, [32]byte{}, false, nil
	}
	if v == 0 {
		return 0, [32]byte{}, false, fmt.Errorf("%w: the vault reports an anchor at version 0", anchor.ErrConflict)
	}
	if hash == anchor.Moved {
		return 0, [32]byte{}, false, fmt.Errorf("%w (%w): %s at version %d", anchor.ErrConflict, anchor.ErrMoved, name, v)
	}
	return v, hash, true, nil
}

// Advance implements anchor.Anchor.
func (a *Anchor) Advance(name string, from uint64, prev, next [32]byte) error {
	h, err := a.Handle(name)
	if err != nil {
		return err
	}
	if from == ^uint64(0) {
		return errors.New("vaultstore: anchor version overflow")
	}
	if prev == anchor.Moved || next == anchor.Moved {
		return fmt.Errorf("%w (%w): %s is sealed or would be", anchor.ErrConflict, anchor.ErrMoved, name)
	}
	if from == 0 && prev != ([32]byte{}) {
		return fmt.Errorf("%w: a first advance must start from the zero hash", anchor.ErrMismatch)
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	return mapErr(a.q.AnchorAdvance(ctx, h, from, prev, next))
}

var _ anchor.Anchor = (*Anchor)(nil)
