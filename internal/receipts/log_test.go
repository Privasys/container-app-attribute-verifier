// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package receipts

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/Privasys/container-app-attribute-verifier/internal/envelope"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

type memAnchor struct {
	size int64
	root tlog.Hash
	fail error
}

func (a *memAnchor) Load() (int64, tlog.Hash, error) { return a.size, a.root, nil }
func (a *memAnchor) Save(n int64, r tlog.Hash) error {
	if a.fail != nil {
		return a.fail
	}
	a.size, a.root = n, r
	return nil
}

func pair(t *testing.T) *keys.Pair {
	k := bytes.Repeat([]byte{0x0b}, 32)
	p, err := keys.DerivePair(func(m []byte) ([]byte, error) {
		h := hmac.New(sha256.New, k)
		h.Write(m)
		return h.Sum(nil), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func() error { return nil }
	p.ES256.Gate, p.MLDSA.Gate = open, open
	return p
}

func newLog(t *testing.T, dir string, a *memAnchor) (*Log, *FileStore) {
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	l, err := New("verifier.privasys.org/av/1", s, a, pair(t).EnvelopeSigners())
	if err != nil {
		s.Close()
		t.Fatal(err)
	}
	return l, s
}

func d(i int) [32]byte { return Digest(string(rune('a'+i%26)) + string(rune(i))) }

func TestAppendProveAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	a := &memAnchor{}
	l, s := newLog(t, dir, a)
	defer s.Close()
	const n = 37
	for i := 0; i < n; i++ {
		idx, err := l.Append(d(i))
		if err != nil || idx != int64(i) {
			t.Fatalf("append %d: %d %v", i, idx, err)
		}
	}
	if idx, _ := l.Append(d(5)); idx != 5 {
		t.Fatal("a digest already in the log was appended again")
	}
	env, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := envelope.NewPin(Label, Tree, pair(t).EnvelopeKeys()...)
	if err != nil {
		t.Fatal(err)
	}
	body, err := envelope.Open(pin, env)
	if err != nil {
		t.Fatalf("the checkpoint does not open: %v", err)
	}
	id, size, root, _, err := ParseNote(body)
	if err != nil || id != "verifier.privasys.org/av/1" || size != n {
		t.Fatalf("note: %q %d %v", id, size, err)
	}
	for _, i := range []int{0, 1, 17, n - 1} {
		x := d(i)
		idx, proof, err := l.Inclusion(x, size)
		if err != nil {
			t.Fatal(err)
		}
		if err := tlog.CheckRecord(proof, size, root, idx, tlog.RecordHash(x[:])); err != nil {
			t.Fatalf("inclusion of %d does not check: %v", i, err)
		}
	}
	if _, _, err := l.Inclusion(Digest("never"), size); !errors.Is(err, ErrNotFound) {
		t.Fatal("a digest never logged was found")
	}
	// Consistency from an earlier tree.
	oldRoot, _ := tlog.TreeHash(10, s)
	p, err := l.Consistency(10, size)
	if err != nil {
		t.Fatal(err)
	}
	if err := tlog.CheckTree(p, size, root, 10, oldRoot); err != nil {
		t.Fatalf("consistency does not check: %v", err)
	}
}

func TestRollbackRefused(t *testing.T) {
	dir := t.TempDir()
	a := &memAnchor{}
	l, s := newLog(t, dir, a)
	for i := 0; i < 5; i++ {
		if _, err := l.Append(d(i)); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	// The store is rolled back to three records; the anchor says five.
	os.Truncate(filepath.Join(dir, "records.bin"), 3*32)
	os.Truncate(filepath.Join(dir, "hashes.bin"), tlog.StoredHashCount(3)*tlog.HashSize)
	s2, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := New("verifier.privasys.org/av/1", s2, a, pair(t).EnvelopeSigners()); err == nil {
		t.Fatal("a rolled-back store was accepted")
	}
}

func TestForkedStoreRefused(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	a := &memAnchor{}
	l, s := newLog(t, dirA, a)
	for i := 0; i < 4; i++ {
		l.Append(d(i))
	}
	s.Close()
	// Another store of the same size but different contents.
	b := &memAnchor{}
	l2, s2 := newLog(t, dirB, b)
	for i := 10; i < 14; i++ {
		l2.Append(d(i))
	}
	s2.Close()
	s3, _ := OpenFileStore(dirB)
	defer s3.Close()
	if _, err := New("verifier.privasys.org/av/1", s3, a, pair(t).EnvelopeSigners()); err == nil {
		t.Fatal("a store that does not contain the anchored tree was accepted")
	}
}

func TestReopenAndTornHashes(t *testing.T) {
	dir := t.TempDir()
	a := &memAnchor{}
	l, s := newLog(t, dir, a)
	for i := 0; i < 6; i++ {
		l.Append(d(i))
	}
	s.Close()
	// A crash after the hashes were written but before the record: extra
	// hashes are trimmed on open.
	f, _ := os.OpenFile(filepath.Join(dir, "hashes.bin"), os.O_APPEND|os.O_WRONLY, 0)
	f.Write(make([]byte, 2*tlog.HashSize))
	f.Close()
	l2, s2 := newLog(t, dir, a)
	defer s2.Close()
	if idx, err := l2.Append(d(6)); err != nil || idx != 6 {
		t.Fatalf("append after reopen: %d %v", idx, err)
	}
}

func TestAnchorFailureIsReported(t *testing.T) {
	a := &memAnchor{}
	l, s := newLog(t, t.TempDir(), a)
	defer s.Close()
	a.fail = errors.New("vault down")
	if _, err := l.Append(d(1)); err == nil {
		t.Fatal("an append whose anchor failed was reported as done")
	}
}

func TestNoteRoundTrip(t *testing.T) {
	var r tlog.Hash
	r[0] = 7
	at := time.Unix(1_800_000_000, 0)
	id, n, root, got, err := ParseNote(Note("log-1", 42, r, at))
	if err != nil || id != "log-1" || n != 42 || root != r || !got.Equal(at) {
		t.Fatal("note does not round-trip")
	}
	if _, _, _, _, err := ParseNote([]byte("log-1\n42\nAAAA\n")); err == nil {
		t.Fatal("a malformed note was accepted")
	}
}

func TestCheckpointGate(t *testing.T) {
	p := pair(t)
	p.MLDSA.Gate = nil
	s, _ := OpenFileStore(t.TempDir())
	defer s.Close()
	l, err := New("log", s, &memAnchor{}, p.EnvelopeSigners())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(); err == nil {
		t.Fatal("a checkpoint was signed by a key with no gate")
	}
}

func TestHostInsertedRecordsAreDropped(t *testing.T) {
	dir := t.TempDir()
	a := &memAnchor{}
	l, s := newLog(t, dir, a)
	for i := 0; i < 5; i++ {
		l.Append(d(i))
	}
	// The host appends a record behind the log's back, through the store.
	evil := Digest("slipped in")
	hashes, err := tlog.StoredHashes(5, evil[:], s)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(5, evil, hashes); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Inclusion(evil, 6); err == nil {
		t.Fatal("a record the verifier never appended was proved")
	}
	env, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := envelope.NewPin(Label, Tree, pair(t).EnvelopeKeys()...)
	body, _ := envelope.Open(pin, env)
	if _, size, _, _, _ := ParseNote(body); size != 5 {
		t.Fatalf("the checkpoint covers %d records, want the anchored 5", size)
	}
	if n, _ := s.Size(); n != 5 {
		t.Fatalf("the store holds %d records, want 5", n)
	}
	// The dedupe lookup no longer vouches for it either: appending it now
	// gives it a real, anchored index.
	if idx, err := l.Append(evil); err != nil || idx != 5 || a.size != 6 {
		t.Fatalf("append after the drop: %d %v (anchor %d)", idx, err, a.size)
	}
	s.Close()
	// The same on reopen: a record written to the files is dropped at load.
	s2, _ := OpenFileStore(dir)
	h2, _ := tlog.StoredHashes(6, evil[:], s2)
	other := Digest("again")
	h2, _ = tlog.StoredHashes(6, other[:], s2)
	s2.Append(6, other, h2)
	s2.Close()
	l3, s3 := newLog(t, dir, a)
	defer s3.Close()
	if n, _ := s3.Size(); n != 6 {
		t.Fatalf("reopen kept %d records, want the anchored 6", n)
	}
	_ = l3
}
