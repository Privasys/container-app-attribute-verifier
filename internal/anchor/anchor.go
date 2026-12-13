// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package anchor names the two halves of every piece of state the verifier
// keeps outside the enclave (F5 sections 5 and 7): the bytes, in
// replicated storage the host can see and alter, and a small (version,
// hash) anchor in the vault, which the host cannot roll back. State is
// taken only when it matches its anchor.
package anchor

import "errors"

// Blobs is replicated storage outside the enclave. Integrity never comes
// from it.
type Blobs interface {
	Get(name string) ([]byte, error) // wraps os.ErrNotExist when absent
	Put(name string, data []byte) error
}

// ErrConflict is the vault's answer when its members disagree on the hash
// at the highest version: no state can be trusted until the verifier's
// repair path runs. It is distinct from a compare-and-set mismatch.
var ErrConflict = errors.New("anchor: the vault members disagree on the anchored state")

// ErrUnsynced is the vault's answer when too few members hold a synced
// anchor (all of them restarted at once). It is always returned wrapped
// together with ErrConflict, so every caller fails closed and alerts the
// same way; only an operator-confirmed repair from the latest published
// checkpoint clears it.
var ErrUnsynced = errors.New("anchor: too few vault members hold a synced anchor")

// ErrMismatch is a compare-and-set refusal: the anchor is not at the
// version and hash the caller started from.
var ErrMismatch = errors.New("anchor: the anchor is not where the caller started from")

// Anchor keeps the latest (version, hash) of a state in the vault (Vaults'
// design, agreed with Security, 2026-12-13).
type Anchor interface {
	// Load returns the anchored version and hash; ok is false when nothing
	// was ever anchored under name. It returns ErrConflict when the members
	// disagree.
	Load(name string) (version uint64, hash [32]byte, ok bool, err error)
	// Advance moves name from (from, prev) to (from+1, next). It is
	// idempotent: repeating it with the same next converges, a different
	// next at from+1 is refused with ErrMismatch. from 0 with a zero prev
	// means nothing anchored yet.
	Advance(name string, from uint64, prev, next [32]byte) error
}

// AdvanceRetries is how many times a transient Advance failure is retried
// with the same arguments before the state is treated as broken; a retry
// is safe because Advance is idempotent.
const AdvanceRetries = 3

// AdvanceWithRetry advances, retrying transient failures only. A mismatch
// or a conflict is returned at once.
func AdvanceWithRetry(a Anchor, name string, from uint64, prev, next [32]byte) error {
	var err error
	for i := 0; i < AdvanceRetries; i++ {
		err = a.Advance(name, from, prev, next)
		if err == nil || errors.Is(err, ErrMismatch) || errors.Is(err, ErrConflict) {
			return err
		}
	}
	return err
}
