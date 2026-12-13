// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package receipts is the verifier's issuance receipt log: an RFC 9162
// Merkle log (golang.org/x/mod/sumdb/tlog, RFC 6962 hashing) of every
// credential it issues, with checkpoints signed by both keys in the
// envelope shared with Monitoring.
//
// A leaf's input is the 32-byte SHA-256 of the credential's first-signature
// compact form (protected.payload.signature), so a presentation of any
// subset of disclosures maps to the same leaf. Nothing else goes in: no
// app, no user, no time.
//
// Integrity comes from the signed checkpoints, so the hashes may live in
// storage outside the enclave. Against rollback, the latest (size, root) is
// anchored separately (in the vault), and the log refuses to append unless
// the store is consistent with the anchor.
package receipts

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/Privasys/container-app-attribute-verifier/internal/envelope"
)

// Checkpoint signature label and tree name (signature profile register).
const (
	Label = "privasys-verifier-ledger-root-sig-v1"
	Tree  = "rfc9162"
)

// Store keeps the log's stored hashes and its digest index. Writes must be
// durable before they return.
type Store interface {
	tlog.HashReader
	// Size is the number of records.
	Size() (int64, error)
	// Append stores record n's digest and the hashes tlog.StoredHashes
	// returned for it, which start at tlog.StoredHashIndex(0, n).
	Append(n int64, digest [32]byte, hashes []tlog.Hash) error
	// Lookup finds a record by digest.
	Lookup(digest [32]byte) (int64, bool, error)
	// Truncate drops every record from n on, with its hashes.
	Truncate(n int64) error
}

// Anchor holds the latest (size, root) outside the store.
type Anchor interface {
	Load() (size int64, root tlog.Hash, err error)
	Save(size int64, root tlog.Hash) error
}

// Log appends receipts and proves them.
type Log struct {
	mu      sync.Mutex
	id      string
	store   Store
	anchor  Anchor
	signers []envelope.Signer
	now     func() time.Time
}

// New opens the log named id (the checkpoint origin line, stable and never
// reused) and checks the store against the anchor.
func New(id string, store Store, anchor Anchor, signers []envelope.Signer) (*Log, error) {
	if id == "" || strings.ContainsAny(id, "\n") || store == nil || anchor == nil || len(signers) == 0 {
		return nil, errors.New("receipts: a log id, a store, an anchor and signers are required")
	}
	l := &Log{id: id, store: store, anchor: anchor, signers: signers, now: time.Now}
	if _, _, err := l.consistent(); err != nil {
		return nil, err
	}
	return l, nil
}

// consistent brings the store to exactly the anchored tree and returns its
// size and root. The store is writable by the host, so the verifier signs
// and appends only over the tree it anchored itself: records beyond the
// anchor are dropped. Their only legitimate cause is a crash between the
// store write and anchor.Save, after which the append had failed and no
// credential went out.
func (l *Log) consistent() (int64, tlog.Hash, error) {
	size, err := l.store.Size()
	if err != nil {
		return 0, tlog.Hash{}, err
	}
	asize, aroot, err := l.anchor.Load()
	if err != nil {
		return 0, tlog.Hash{}, err
	}
	if size < asize {
		return 0, tlog.Hash{}, fmt.Errorf("receipts: the store has %d records, the anchor %d: rollback", size, asize)
	}
	if size > asize {
		log.Printf("receipts: dropping %d records beyond the anchored tree (%d)", size-asize, asize)
		if err := l.store.Truncate(asize); err != nil {
			return 0, tlog.Hash{}, err
		}
		if size, err = l.store.Size(); err != nil {
			return 0, tlog.Hash{}, err
		}
		if size != asize {
			return 0, tlog.Hash{}, errors.New("receipts: the store did not come back to the anchored size")
		}
	}
	if asize > 0 {
		h, err := tlog.TreeHash(asize, l.store)
		if err != nil {
			return 0, tlog.Hash{}, err
		}
		if h != aroot {
			return 0, tlog.Hash{}, errors.New("receipts: the store does not contain the anchored tree")
		}
	}
	var root tlog.Hash
	if size > 0 {
		if root, err = tlog.TreeHash(size, l.store); err != nil {
			return 0, tlog.Hash{}, err
		}
	}
	return size, root, nil
}

// Digest is a credential's leaf input: SHA-256 of its first-signature
// compact form.
func Digest(compact string) [32]byte { return sha256.Sum256([]byte(compact)) }

// Append logs a digest durably and returns its index. A digest already in
// the log is not appended twice.
func (l *Log) Append(digest [32]byte) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// consistent first, so a record the host slipped in is dropped before the
	// dedupe lookup could vouch for it.
	n, _, err := l.consistent()
	if err != nil {
		return 0, err
	}
	if i, ok, err := l.store.Lookup(digest); err != nil {
		return 0, err
	} else if ok {
		return i, nil
	}
	hashes, err := tlog.StoredHashes(n, digest[:], l.store)
	if err != nil {
		return 0, err
	}
	if err := l.store.Append(n, digest, hashes); err != nil {
		return 0, err
	}
	root, err := tlog.TreeHash(n+1, l.store)
	if err != nil {
		return 0, err
	}
	if err := l.anchor.Save(n+1, root); err != nil {
		return 0, err
	}
	return n, nil
}

// Note is the C2SP tlog-checkpoint body: origin, size, base64 root, and an
// extension line with the time it was made.
func Note(id string, size int64, root tlog.Hash, at time.Time) []byte {
	return []byte(fmt.Sprintf("%s\n%d\n%s\ntime %d\n", id, size, base64.StdEncoding.EncodeToString(root[:]), at.Unix()))
}

// Checkpoint seals the current tree in the shared envelope.
func (l *Log) Checkpoint() (*envelope.Envelope, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	size, root, err := l.consistent()
	if err != nil {
		return nil, err
	}
	return envelope.Seal(Label, Tree, Note(l.id, size, root, l.now()), l.signers...)
}

// Inclusion proves the record with digest is in the tree of size treeSize.
func (l *Log) Inclusion(digest [32]byte, treeSize int64) (int64, tlog.RecordProof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, _, err := l.consistent(); err != nil {
		return 0, nil, err
	}
	n, ok, err := l.store.Lookup(digest)
	if err != nil {
		return 0, nil, err
	}
	if !ok {
		return 0, nil, ErrNotFound
	}
	size, err := l.store.Size()
	if err != nil {
		return 0, nil, err
	}
	if treeSize <= n || treeSize > size {
		return 0, nil, errors.New("receipts: the tree size does not contain the record")
	}
	p, err := tlog.ProveRecord(treeSize, n, l.store)
	return n, p, err
}

// Consistency proves the tree of size newer extends the tree of size older.
func (l *Log) Consistency(older, newer int64) (tlog.TreeProof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, _, err := l.consistent(); err != nil {
		return nil, err
	}
	size, err := l.store.Size()
	if err != nil {
		return nil, err
	}
	if older < 1 || older > newer || newer > size {
		return nil, errors.New("receipts: bad tree sizes")
	}
	return tlog.ProveTree(newer, older, l.store)
}

// ErrNotFound is Inclusion's error for a digest the log never held.
var ErrNotFound = errors.New("receipts: not in the log")

// ParseNote reads a checkpoint body back (for auditors and tests).
func ParseNote(body []byte) (id string, size int64, root tlog.Hash, at time.Time, err error) {
	lines := strings.Split(string(body), "\n")
	if len(lines) != 5 || lines[4] != "" || !strings.HasPrefix(lines[3], "time ") {
		return "", 0, root, at, errors.New("receipts: malformed checkpoint")
	}
	if size, err = strconv.ParseInt(lines[1], 10, 64); err != nil || size < 0 {
		return "", 0, root, at, errors.New("receipts: malformed size")
	}
	r, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(r) != tlog.HashSize {
		return "", 0, root, at, errors.New("receipts: malformed root")
	}
	copy(root[:], r)
	sec, err := strconv.ParseInt(strings.TrimPrefix(lines[3], "time "), 10, 64)
	if err != nil {
		return "", 0, root, at, errors.New("receipts: malformed time")
	}
	return lines[0], size, root, time.Unix(sec, 0), nil
}
