// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package issuance records, per issued credential, its status index and
// the source proof it came from (F5 section 7), so every credential of a
// source check can be revoked together (fraud, a changed source) and the
// daily cap can be counted. Nothing about an app is recorded, and times are
// kept to the hour only.
//
// The record lives outside the enclave, so the host could delete, rewrite
// or roll it back and keep a fraudulent source's credentials alive
// (Security, 2026-12-13). So each entry is encrypted under a vault-derived
// key, chained to the one before, and the chain's head is anchored in the
// vault before Record returns; Load takes exactly the anchored chain.
package issuance

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
)

// Entry is one issued credential.
type Entry struct {
	JTI  string `json:"jti"`
	Idx  int    `json:"idx"`
	URI  string `json:"uri"`
	Hour int64  `json:"hour"` // unix time floored to the hour
}

// ChainLabel separates the record's chain hashes from every other hash.
const ChainLabel = "privasys-issuance-chain-v1"

// ErrUnanchored stops issuance and revoke-by-source while the record does
// not match its vault anchor.
var ErrUnanchored = errors.New("issuance: the record does not match its vault anchor")

// Record is one instance's issuance record. It implements
// oid4vci.IssuanceRecord.
type Record struct {
	Name  string // anchor name and blob prefix, e.g. "issuance-<log id>"
	Blobs anchor.Blobs
	Anch  anchor.Anchor
	Key   [32]byte // keys.DeriveIssuanceKey
	Alert func(error)

	mu     sync.Mutex
	aead   cipher.AEAD
	n      uint64
	head   [32]byte
	by     map[string][]Entry
	broken error
}

func (r *Record) blobName(i uint64) string { return r.Name + "/" + strconv.FormatUint(i, 10) }

func (r *Record) aad(i uint64, prev [32]byte) []byte {
	b := append([]byte(r.Name), 0)
	b = binary.BigEndian.AppendUint64(b, i)
	return append(b, prev[:]...)
}

func chain(prev [32]byte, blob []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(ChainLabel))
	h.Write([]byte{0})
	h.Write(prev[:])
	h.Write(blob)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (r *Record) fail(err error) error {
	r.broken = err
	if r.Alert != nil {
		r.Alert(err)
	}
	return err
}

// Load reads exactly the anchored chain: entries 1..n, each decrypted
// under its position and predecessor, and the recomputed head must equal
// the anchored one. Entries the host wrote past n are ignored.
func (r *Record) Load() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Name == "" || strings.ContainsRune(r.Name, 0) {
		return errors.New("issuance: the record needs a name")
	}
	block, err := aes.NewCipher(r.Key[:])
	if err != nil {
		return err
	}
	if r.aead, err = cipher.NewGCM(block); err != nil {
		return err
	}
	n, want, ok, err := r.Anch.Load(r.Name)
	if err != nil {
		if errors.Is(err, anchor.ErrConflict) {
			return r.fail(err)
		}
		return err
	}
	by := map[string][]Entry{}
	var head [32]byte
	if ok {
		for i := uint64(1); i <= n; i++ {
			blob, err := r.Blobs.Get(r.blobName(i))
			if err != nil {
				return r.fail(fmt.Errorf("%w: entry %d is missing", ErrUnanchored, i))
			}
			ns := r.aead.NonceSize()
			if len(blob) < ns {
				return r.fail(fmt.Errorf("%w: entry %d is short", ErrUnanchored, i))
			}
			pt, err := r.aead.Open(nil, blob[:ns], blob[ns:], r.aad(i, head))
			if err != nil {
				return r.fail(fmt.Errorf("%w: entry %d does not decrypt in place", ErrUnanchored, i))
			}
			var e Entry
			if err := json.Unmarshal(pt, &e); err != nil || e.JTI == "" {
				return r.fail(fmt.Errorf("%w: entry %d does not parse", ErrUnanchored, i))
			}
			by[e.JTI] = append(by[e.JTI], e)
			head = chain(head, blob)
		}
		if head != want {
			return r.fail(fmt.Errorf("%w: the chain head differs", ErrUnanchored))
		}
	} else {
		n = 0
	}
	r.n, r.head, r.by, r.broken = n, head, by, nil
	return nil
}

func (r *Record) ready() error {
	if r.broken != nil {
		return r.broken
	}
	if r.by == nil {
		return errors.New("issuance: not loaded")
	}
	return nil
}

func hour(t time.Time) int64 { return t.Unix() - t.Unix()%3600 }

// CountSince is how many credentials jti yielded from the hour of t on.
// Hour rounding can count up to an hour more than 24 hours back, which
// only makes the cap stricter.
func (r *Record) CountSince(jti string, t time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ready(); err != nil {
		return 0, err
	}
	h, n := hour(t), 0
	for _, e := range r.by[jti] {
		if e.Hour >= h {
			n++
		}
	}
	return n, nil
}

// Record appends one entry: encrypt, store as entry n+1, advance the
// anchor from n with the new head, and only then count it.
func (r *Record) Record(jti string, idx int, uri string, at time.Time) error {
	e := Entry{JTI: jti, Idx: idx, URI: uri, Hour: hour(at)}
	pt, err := json.Marshal(e)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ready(); err != nil {
		return err
	}
	i := r.n + 1
	nonce := make([]byte, r.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	blob := r.aead.Seal(nonce, nonce, pt, r.aad(i, r.head))
	if err := r.Blobs.Put(r.blobName(i), blob); err != nil {
		return fmt.Errorf("issuance: store: %w", err)
	}
	head := chain(r.head, blob)
	if err := anchor.AdvanceWithRetry(r.Anch, r.Name, r.n, r.head, head); err != nil {
		return r.fail(fmt.Errorf("%w: advance %d: %v", ErrUnanchored, r.n, err))
	}
	r.n, r.head = i, head
	r.by[jti] = append(r.by[jti], e)
	return nil
}

// ForSource lists every credential issued from jti, to revoke them.
func (r *Record) ForSource(jti string) ([]Entry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ready(); err != nil {
		return nil, err
	}
	return append([]Entry(nil), r.by[jti]...), nil
}
