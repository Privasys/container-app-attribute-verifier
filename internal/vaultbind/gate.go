// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/owner"
)

// GenesisGate holds one pending genesis statement and lets it go only on the
// owner's approval. Its Await is Start.Genesis; its Handler serves the
// owner-only routes the CLI uses: GET /vault/genesis (the pending statement)
// and POST /vault/genesis (privasys.id's approval token).
type GenesisGate struct {
	Approver owner.Approver
	OwnerSub string
	Now      func() time.Time

	mu       sync.Mutex
	pending  *GenesisStatement
	target   string
	approved chan struct{}
	spent    spentApprovals
}

// NewGenesisGate returns a gate for this binary's compiled owner and
// approver.
func NewGenesisGate() *GenesisGate {
	p := owner.Principal()
	return &GenesisGate{Approver: owner.CompiledApprover(), OwnerSub: p.Oidc.Sub, Now: time.Now}
}

func (g *GenesisGate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Await publishes st as the pending statement and waits for the owner's
// approval of exactly it, until it expires or ctx ends.
func (g *GenesisGate) Await(ctx context.Context, st GenesisStatement) error {
	target, err := st.Target()
	if err != nil {
		return err
	}
	done := make(chan struct{})
	g.mu.Lock()
	s := st
	g.pending, g.target, g.approved = &s, target, done
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if g.approved == done {
			g.pending, g.target, g.approved = nil, "", nil
		}
		g.mu.Unlock()
	}()
	wait := time.Until(time.Unix(st.Exp, 0))
	if wait <= 0 {
		return errors.New("genesis: the statement expired before it was published")
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
		return nil
	case <-t.C:
		return errors.New("genesis: no approval before the statement expired")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Approve checks a token against the pending statement and, when it is the
// owner's approval of exactly it, lets Await return.
func (g *GenesisGate) Approve(token string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending == nil {
		return errors.New("genesis: nothing is pending")
	}
	if err := VerifyGenesisApproval(token, *g.pending, g.Approver, g.OwnerSub, g.now(), &g.spent); err != nil {
		return err
	}
	close(g.approved)
	g.pending, g.target, g.approved = nil, "", nil
	return nil
}

// Handler serves GET and POST /vault/genesis. The runtime admits only the
// app's owner (x-privasys.auth "owner" in the measured manifest); the
// approval itself is the token, verified here whoever posts it.
func (g *GenesisGate) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			g.mu.Lock()
			p, target := g.pending, g.target
			g.mu.Unlock()
			if p == nil {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "no genesis is pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"operation": OpGenesis, "genesis": p, "target": target,
				"handle": p.AppID, "members": p.memberIDs(), "policy_version": 0,
			})
		case http.MethodPost:
			var in struct {
				Token string `json:"token"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil || in.Token == "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "body must be {\"token\": \"...\"}"})
				return
			}
			if err := g.Approve(in.Token); err != nil {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "approved"})
		default:
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}
