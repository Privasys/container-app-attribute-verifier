// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package receipts

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/mod/sumdb/tlog"
)

// FileStore keeps the log in two append-only files: hashes.bin (every
// stored hash, 32 bytes each, at its tlog stored-hash index) and
// records.bin (each record's digest, 32 bytes, at its index). Each append is
// synced before it returns. Integrity rests on the signed checkpoints and
// the anchor, not on these files.
type FileStore struct {
	mu      sync.Mutex
	hashes  *os.File
	records *os.File
	index   map[[32]byte]int64
	nHashes int64
	nRecs   int64
}

// OpenFileStore opens or creates the store in dir.
func OpenFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	h, err := os.OpenFile(filepath.Join(dir, "hashes.bin"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenFile(filepath.Join(dir, "records.bin"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		h.Close()
		return nil, err
	}
	s := &FileStore{hashes: h, records: r, index: map[[32]byte]int64{}}
	hi, err := h.Stat()
	if err != nil {
		return nil, err
	}
	ri, err := r.Stat()
	if err != nil {
		return nil, err
	}
	if hi.Size()%tlog.HashSize != 0 || ri.Size()%32 != 0 {
		return nil, errors.New("receipts: a store file has a torn write")
	}
	s.nHashes, s.nRecs = hi.Size()/tlog.HashSize, ri.Size()/32
	// A crash between the two writes leaves hashes for a record that is not
	// in records.bin: trim them back to what the record count implies.
	if want := tlog.StoredHashCount(s.nRecs); s.nHashes != want {
		if s.nHashes < want {
			return nil, errors.New("receipts: hashes.bin is shorter than its records")
		}
		if err := h.Truncate(want * tlog.HashSize); err != nil {
			return nil, err
		}
		s.nHashes = want
	}
	buf := make([]byte, 32)
	for i := int64(0); i < s.nRecs; i++ {
		if _, err := r.ReadAt(buf, i*32); err != nil {
			return nil, err
		}
		var d [32]byte
		copy(d[:], buf)
		s.index[d] = i
	}
	return s, nil
}

// Size implements Store.
func (s *FileStore) Size() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nRecs, nil
}

// ReadHashes implements tlog.HashReader.
func (s *FileStore) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tlog.Hash, len(indexes))
	for i, x := range indexes {
		if x < 0 || x >= s.nHashes {
			return nil, fmt.Errorf("receipts: hash %d is not stored", x)
		}
		if _, err := s.hashes.ReadAt(out[i][:], x*tlog.HashSize); err != nil && err != io.EOF {
			return nil, err
		}
	}
	return out, nil
}

// Append implements Store: hashes first, then the record, each synced.
func (s *FileStore) Append(n int64, digest [32]byte, hashes []tlog.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n != s.nRecs || tlog.StoredHashIndex(0, n) != s.nHashes {
		return errors.New("receipts: append out of order")
	}
	buf := make([]byte, 0, len(hashes)*tlog.HashSize)
	for _, h := range hashes {
		buf = append(buf, h[:]...)
	}
	if _, err := s.hashes.WriteAt(buf, s.nHashes*tlog.HashSize); err != nil {
		return err
	}
	if err := s.hashes.Sync(); err != nil {
		return err
	}
	if _, err := s.records.WriteAt(digest[:], n*32); err != nil {
		return err
	}
	if err := s.records.Sync(); err != nil {
		return err
	}
	s.nHashes += int64(len(hashes))
	s.nRecs++
	s.index[digest] = n
	return nil
}

// Lookup implements Store.
func (s *FileStore) Lookup(digest [32]byte) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.index[digest]
	return n, ok, nil
}

// Close closes both files.
func (s *FileStore) Close() error {
	return errors.Join(s.hashes.Close(), s.records.Close())
}

// Truncate implements Store: records from n on and their hashes are
// dropped, synced, and removed from the index.
func (s *FileStore) Truncate(n int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < 0 || n > s.nRecs {
		return errors.New("receipts: truncate beyond the store")
	}
	if err := s.records.Truncate(n * 32); err != nil {
		return err
	}
	if err := s.records.Sync(); err != nil {
		return err
	}
	h := tlog.StoredHashCount(n)
	if err := s.hashes.Truncate(h * tlog.HashSize); err != nil {
		return err
	}
	if err := s.hashes.Sync(); err != nil {
		return err
	}
	for d, i := range s.index {
		if i >= n {
			delete(s.index, d)
		}
	}
	s.nRecs, s.nHashes = n, h
	return nil
}
