// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"crypto/sha256"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
)

// StatementLife is how long a used device statement is remembered: the
// life of the c_nonces inside its proofs, after which the proofs fail on
// their own.
const StatementLife = oid4vci.NonceValidity

// statementSet makes each credential request's device statement one-shot
// (Security, 2026-12-13). A replayed request cannot get credentials for the
// replayer, whose keys are not in it, but it would spend the victim's daily
// cap and status-list indices. A statement is reserved when its request
// starts, kept once credentials are issued, and released if the request
// fails, so an honest retry of a failed request still works while two
// copies in flight never both pass. In memory only: a restart forgets it,
// which the per-device rate limit and the daily cap bound.
type statementSet struct {
	mu    sync.Mutex
	until map[[32]byte]time.Time // statement hash -> forget after
	adds  int
}

// reserve claims a statement, refusing one already reserved or used and
// not yet expired.
func (s *statementSet) reserve(statement []byte, now time.Time) ([32]byte, bool) {
	h := sha256.Sum256(statement)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = map[[32]byte]time.Time{}
	}
	if t, ok := s.until[h]; ok && now.Before(t) {
		return h, false
	}
	// Expired entries are swept every 256 claims, so the set stays bounded
	// by the requests of the last nonce life.
	if s.adds++; s.adds%256 == 0 {
		for k, t := range s.until {
			if !now.Before(t) {
				delete(s.until, k)
			}
		}
	}
	s.until[h] = now.Add(StatementLife)
	return h, true
}

// release frees a reserved statement whose request issued nothing.
func (s *statementSet) release(h [32]byte) {
	s.mu.Lock()
	delete(s.until, h)
	s.mu.Unlock()
}
