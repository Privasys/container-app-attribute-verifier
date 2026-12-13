// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/receipts"
	"github.com/Privasys/container-app-attribute-verifier/internal/statuslist"
)

// statusCacheFor bounds how long a signed list is reused: well inside its
// one-hour time to live and two-hour validity.
const statusCacheFor = 5 * time.Minute

type statusCache struct {
	mu     sync.Mutex
	at     time.Time
	tokens map[string]string
}

// statusList serves GET /status/<scope>/<n>: the list token whose uri is
// this request's, signed from anchored state only.
func (s *Server) statusList(w http.ResponseWriter, r *http.Request, is *Issuance) {
	uri := is.Issuer.Iss + "/status/" + r.PathValue("path")
	now := s.o.Now()
	s.statusTokens.mu.Lock()
	if s.statusTokens.tokens == nil || now.Sub(s.statusTokens.at) > statusCacheFor {
		toks, err := is.Status.Tokens(is.StatusSigner, now)
		if err != nil {
			s.statusTokens.mu.Unlock()
			// Never a stale or unanchored list: relying parties refuse once
			// the last good one expires.
			writeError(w, http.StatusServiceUnavailable, "the status list is unavailable")
			return
		}
		s.statusTokens.tokens, s.statusTokens.at = toks, now
	}
	tok, ok := s.statusTokens.tokens[uri]
	s.statusTokens.mu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "no such status list")
		return
	}
	w.Header().Set("Content-Type", statuslist.MediaType)
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(statuslist.TTL/time.Second)))
	_, _ = w.Write([]byte(tok))
}

// checkpoint serves GET /receipts/checkpoint: the dual-signed checkpoint
// envelope of this instance's receipt log.
func (s *Server) checkpoint(w http.ResponseWriter, r *http.Request, is *Issuance) {
	env, err := is.Log.Checkpoint()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the receipt log is unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, env)
}

// inclusion serves GET /receipts/inclusion?leaf=<b64url sha256>&size=<n>.
// Asking reveals only that someone holds that credential.
func (s *Server) inclusion(w http.ResponseWriter, r *http.Request, is *Issuance) {
	leaf, err := jose.UnB64(r.URL.Query().Get("leaf"))
	if err != nil || len(leaf) != 32 {
		writeError(w, 400, "leaf must be a base64url SHA-256")
		return
	}
	size, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	if err != nil || size <= 0 {
		writeError(w, 400, "size must be a positive tree size")
		return
	}
	var d [32]byte
	copy(d[:], leaf)
	idx, proof, err := is.Log.Inclusion(d, size)
	if errors.Is(err, receipts.ErrNotFound) {
		writeError(w, 404, "no such receipt")
		return
	}
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	hashes := make([]string, len(proof))
	for i, h := range proof {
		hashes[i] = jose.B64(h[:])
	}
	writeJSON(w, 200, map[string]any{"index": idx, "tree_size": size, "proof": hashes})
}

// consistency serves GET /receipts/consistency?old=<n>&new=<m>.
func (s *Server) consistency(w http.ResponseWriter, r *http.Request, is *Issuance) {
	q := r.URL.Query()
	older, err1 := strconv.ParseInt(q.Get("old"), 10, 64)
	newer, err2 := strconv.ParseInt(q.Get("new"), 10, 64)
	if err1 != nil || err2 != nil || older <= 0 || newer < older {
		writeError(w, 400, "old and new must be tree sizes, old <= new")
		return
	}
	p, err := is.Log.Consistency(older, newer)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	hashes := make([]string, len(p))
	for i, h := range p {
		hashes[i] = jose.B64(h[:])
	}
	writeJSON(w, 200, map[string]any{"old": older, "new": newer, "proof": hashes})
}
