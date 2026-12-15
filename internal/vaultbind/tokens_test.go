// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAttTokensRefresh(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_000_000, 0)
	calls := 0
	var nextTok string
	var nextExp int64
	var fail error
	tk := &attTokens{tok: "t0", exp: now.Add(time.Hour), now: func() time.Time { return now },
		fetch: func(context.Context) (string, int64, error) { calls++; return nextTok, nextExp, fail }}

	// Fresh: the grant's own token, no fetch.
	if got, err := tk.Token(ctx); err != nil || got != "t0" || calls != 0 {
		t.Fatalf("fresh: %q %v after %d fetches", got, err, calls)
	}
	// Within TokenRefreshBefore of expiry: a new token.
	now = now.Add(time.Hour - TokenRefreshBefore + time.Second)
	nextTok, nextExp = "t1", now.Add(time.Hour).Unix()
	if got, err := tk.Token(ctx); err != nil || got != "t1" || calls != 1 {
		t.Fatalf("refresh: %q %v after %d fetches", got, err, calls)
	}
	if got, _ := tk.Token(ctx); got != "t1" || calls != 1 {
		t.Fatalf("cached: %q after %d fetches", got, calls)
	}
	// A failed fetch keeps a token that is still valid...
	now = now.Add(time.Hour - TokenRefreshBefore + time.Second)
	fail = errors.New("control plane down")
	if got, err := tk.Token(ctx); err != nil || got != "t1" {
		t.Fatalf("fetch failed, token still valid: %q %v", got, err)
	}
	// ...and never one that has expired.
	now = now.Add(TokenRefreshBefore)
	if _, err := tk.Token(ctx); err == nil {
		t.Fatal("an expired token was given")
	}
	// An empty token is an error.
	fail, nextTok = nil, ""
	if _, err := tk.Token(ctx); err == nil {
		t.Fatal("an empty token was accepted")
	}
	// No expiry from the control plane: assume tokenLifeUnknown.
	nextTok, nextExp = "t2", 0
	if got, err := tk.Token(ctx); err != nil || got != "t2" || !tk.exp.Equal(now.Add(tokenLifeUnknown)) {
		t.Fatalf("no expiry: %q %v exp %v", got, err, tk.exp)
	}
}

// The token comes from GET /api/v1/attestation/token with the app-identity
// headers; a 503 there keeps a still-valid token.
func TestFetchAttestationToken(t *testing.T) {
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/attestation/token" || r.Header.Get("X-Privasys-App-Identity") == "" ||
			r.Header.Get("X-Privasys-App-Challenge") == "" || r.Header.Get("X-Privasys-App-Evidence") == "" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(status)
		if status == 200 {
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "as-tok", "expires_at": 2_000_000, "attestation_server": "https://as.privasys.org"})
		} else {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "no attestation token is available on this platform"})
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	tok, exp, err := FetchAttestationToken(ctx, srv.Client(), srv.URL+"/", ident{})
	if err != nil || tok != "as-tok" || exp != 2_000_000 {
		t.Fatalf("fetch: %q %d %v", tok, exp, err)
	}

	now := time.Unix(1_000_000, 0)
	tk := &attTokens{tok: "t0", exp: now.Add(2 * time.Minute), now: func() time.Time { return now },
		fetch: func(ctx context.Context) (string, int64, error) {
			return FetchAttestationToken(ctx, srv.Client(), srv.URL, ident{})
		}}
	status = 503
	if got, err := tk.Token(ctx); err != nil || got != "t0" {
		t.Fatalf("503 with a still-valid token: %q %v", got, err)
	}
	now = now.Add(3 * time.Minute)
	if _, err := tk.Token(ctx); err == nil {
		t.Fatal("503 with an expired token gave a token")
	}
	status = 200
	if got, err := tk.Token(ctx); err != nil || got != "as-tok" {
		t.Fatalf("recovered: %q %v", got, err)
	}
}
