// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"errors"
	"fmt"

	"golang.org/x/mod/sumdb/tlog"
)

// ReceiptsAnchor adapts an Anchor to the receipt log's (size, root)
// anchor: the version is the tree size, the hash the root, and each
// append advances it by exactly one.
type ReceiptsAnchor struct {
	A    Anchor
	Name string
}

// Load returns the anchored tree, or the empty tree when nothing was ever
// anchored.
func (r ReceiptsAnchor) Load() (int64, tlog.Hash, error) {
	v, h, ok, err := r.A.Load(r.Name)
	if err != nil || !ok {
		return 0, tlog.Hash{}, err
	}
	if v > 1<<62 {
		return 0, tlog.Hash{}, errors.New("anchor: tree size out of range")
	}
	return int64(v), tlog.Hash(h), nil
}

// Save advances the anchor from size-1 to size with root.
func (r ReceiptsAnchor) Save(size int64, root tlog.Hash) error {
	v, h, ok, err := r.A.Load(r.Name)
	if err != nil {
		return err
	}
	if !ok {
		v, h = 0, [32]byte{}
	}
	if size != int64(v)+1 {
		return fmt.Errorf("%w: tree size %d after anchored %d", ErrMismatch, size, v)
	}
	return AdvanceWithRetry(r.A, r.Name, v, h, [32]byte(root))
}
