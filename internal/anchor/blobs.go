// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DirBlobs is replicated-storage stand-in on the verifier's volume: the
// bytes of each piece of state, which the host can see, alter or roll back.
// Integrity comes only from the vault anchor each piece is checked against.
func DirBlobs(dir string) (Blobs, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &dirBlobs{dir: dir}, nil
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
