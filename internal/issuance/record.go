// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package issuance records, per issued credential, its status index and
// the source proof it came from (F5 section 7), so every credential of a
// source check can be revoked together and the daily cap can be counted.
// Nothing about an app is recorded, and times are kept to the hour only.
package issuance

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one issued credential.
type Entry struct {
	JTI  string `json:"jti"`
	Idx  int    `json:"idx"`
	URI  string `json:"uri"`
	Hour int64  `json:"hour"` // unix time floored to the hour
}

// FileRecord appends entries to one file per instance and keeps them in
// memory. It implements oid4vci.IssuanceRecord.
type FileRecord struct {
	mu  sync.Mutex
	f   *os.File
	by  map[string][]Entry
	now func() time.Time
}

// OpenFileRecord opens (or creates) dir/<name>.jsonl and reads it back. A
// torn last line (a crash mid-write) is dropped and truncated away.
func OpenFileRecord(dir, name string) (*FileRecord, error) {
	if name == "" || filepath.Base(name) != name {
		return nil, errors.New("issuance: bad record name")
	}
	path := filepath.Join(dir, name+".jsonl")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	r := &FileRecord{f: f, by: map[string][]Entry{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	var good int64
	for sc.Scan() {
		line := sc.Bytes()
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil || e.JTI == "" {
			break
		}
		r.by[e.JTI] = append(r.by[e.JTI], e)
		good += int64(len(line)) + 1
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(good, 0); err != nil {
		f.Close()
		return nil, err
	}
	return r, nil
}

func hour(t time.Time) int64 { return t.Unix() - t.Unix()%3600 }

// CountSince is how many credentials jti yielded from the hour of t on.
// Hour rounding can count up to an hour more than 24 hours back, which
// only makes the cap stricter.
func (r *FileRecord) CountSince(jti string, t time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, n := hour(t), 0
	for _, e := range r.by[jti] {
		if e.Hour >= h {
			n++
		}
	}
	return n, nil
}

// Record appends one entry durably (fsync) before returning.
func (r *FileRecord) Record(jti string, idx int, uri string, at time.Time) error {
	e := Entry{JTI: jti, Idx: idx, URI: uri, Hour: hour(at)}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("issuance: %w", err)
	}
	if err := r.f.Sync(); err != nil {
		return fmt.Errorf("issuance: %w", err)
	}
	r.by[jti] = append(r.by[jti], e)
	return nil
}

// ForSource lists every credential issued from jti, to revoke them.
func (r *FileRecord) ForSource(jti string) []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Entry(nil), r.by[jti]...)
}

// Close closes the file.
func (r *FileRecord) Close() error { return r.f.Close() }
