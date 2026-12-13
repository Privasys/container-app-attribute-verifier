// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build devkeys

package anchor

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// fileName maps any name to one flat file name (hex of its bytes), so no
// name can reach a subdirectory or another file, whatever separators or
// dots it holds.
func fileName(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) || len(name) > 100 {
		return "", fmt.Errorf("anchor: bad name %q", name)
	}
	return hex.EncodeToString([]byte(name)), nil
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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

type dirBlobs struct{ dir string }

func (b *dirBlobs) path(name string) (string, error) {
	n, err := fileName(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(b.dir, n), nil
}

func (b *dirBlobs) Get(name string) ([]byte, error) {
	p, err := b.path(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func (b *dirBlobs) Put(name string, data []byte) error {
	p, err := b.path(name)
	if err != nil {
		return err
	}
	return writeAtomic(p, data)
}
