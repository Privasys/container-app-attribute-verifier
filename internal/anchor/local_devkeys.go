// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build devkeys

package anchor

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// Local is the dev stand-in for the vault anchor (Security, 2026-12-13):
// only in -tags devkeys builds, which refuse to start outside the dev
// verifier app and publish 5.4.11 "dev". It keeps anchors and blobs on the
// app's volume, so it has no rollback protection (a host snapshot rolls
// both back together) and does not survive a lost volume. The vault
// anchor is the only production implementation.
const LocalAvailable = true

// Local returns an anchor and blob store under dir.
func Local(dir string) (Anchor, Blobs, error) {
	for _, d := range []string{"anchors", "blobs"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, nil, err
		}
	}
	return &fileAnchor{dir: filepath.Join(dir, "anchors")}, &dirBlobs{dir: filepath.Join(dir, "blobs")}, nil
}

type fileAnchor struct {
	mu  sync.Mutex
	dir string
}

type anchorFile struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
}

func (a *fileAnchor) path(name string) (string, error) {
	n, err := fileName(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(a.dir, n+".json"), nil
}

func (a *fileAnchor) read(name string) (uint64, [32]byte, bool, error) {
	var h [32]byte
	p, err := a.path(name)
	if err != nil {
		return 0, h, false, err
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return 0, h, false, nil
	}
	if err != nil {
		return 0, h, false, err
	}
	var f anchorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return 0, h, false, errors.New("anchor: unreadable local anchor")
	}
	b, err := hex.DecodeString(f.Hash)
	if err != nil || len(b) != 32 {
		return 0, h, false, errors.New("anchor: unreadable local anchor")
	}
	copy(h[:], b)
	return f.Version, h, true, nil
}

func (a *fileAnchor) Load(name string) (uint64, [32]byte, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.read(name)
}

func (a *fileAnchor) Advance(name string, from uint64, prev, next [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, h, ok, err := a.read(name)
	if err != nil {
		return err
	}
	if !ok {
		v, h = 0, [32]byte{}
	}
	if v == from+1 && h == next {
		return nil
	}
	if v != from || h != prev {
		return ErrMismatch
	}
	raw, _ := json.Marshal(anchorFile{Version: from + 1, Hash: hex.EncodeToString(next[:])})
	p, err := a.path(name)
	if err != nil {
		return err
	}
	return writeAtomic(p, raw)
}
