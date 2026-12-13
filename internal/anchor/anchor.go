// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package anchor names the two halves of every piece of state the verifier
// keeps outside the enclave (F5 sections 5 and 7): the bytes, in
// replicated storage the host can see and alter, and a small (version,
// hash) anchor in the vault, which the host cannot roll back. State is
// taken only when it matches its anchor.
package anchor

// Blobs is replicated storage outside the enclave. Integrity never comes
// from it.
type Blobs interface {
	Get(name string) ([]byte, error) // wraps os.ErrNotExist when absent
	Put(name string, data []byte) error
}

// Anchor keeps the latest (version, hash) of a state in the vault.
type Anchor interface {
	// Load returns the anchored version and hash; ok is false when nothing
	// was ever anchored under name.
	Load(name string) (version uint64, hash [32]byte, ok bool, err error)
	// Advance moves name from version from to from+1 with hash, and fails
	// unless the anchored version is from (compare and set; from 0 means
	// nothing anchored yet).
	Advance(name string, from uint64, hash [32]byte) error
}
