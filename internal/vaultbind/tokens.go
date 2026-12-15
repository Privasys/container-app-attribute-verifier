// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TokenRefreshBefore is how long before its expiry the attestation-server
// token is replaced.
const TokenRefreshBefore = 5 * time.Minute

// tokenLifeUnknown is assumed when the control plane gives no expiry.
const tokenLifeUnknown = 30 * time.Minute

func tokenExpiry(unix int64, now time.Time) time.Time {
	if unix > 0 {
		return time.Unix(unix, 0)
	}
	return now.Add(tokenLifeUnknown)
}

// FetchAttestationToken asks the control plane for a bearer for the
// attestation server only (GET /api/v1/attestation/token, attested apps
// only), with the manager's app-identity headers. Grants stay for creating
// keys.
func FetchAttestationToken(ctx context.Context, client *http.Client, baseURL string, id Identity) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/attestation/token", nil)
	if err != nil {
		return "", 0, err
	}
	h, ch, ev, err := id.AppIdentity(ctx)
	if err != nil {
		return "", 0, fmt.Errorf("vaultbind: attested identity: %w", err)
	}
	req.Header.Set("X-Privasys-App-Identity", h)
	req.Header.Set("X-Privasys-App-Challenge", ch)
	req.Header.Set("X-Privasys-App-Evidence", ev)
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("vaultbind: the control plane could not be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return "", 0, fmt.Errorf("vaultbind: attestation token: %d %s", resp.StatusCode, e.Error)
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", 0, fmt.Errorf("vaultbind: attestation token: %w", err)
	}
	if out.Token == "" {
		return "", 0, errors.New("vaultbind: the control plane gave no attestation token")
	}
	return out.Token, out.ExpiresAt, nil
}

// attTokens is the attestation-server bearer for the verifier's vault
// connections. The start-up grant's token lives about an hour, while the
// connections last for the verifier's life and are redialled (their quotes
// verified again) whenever they drop: dev 2026-12-15, the first anchor
// advance, 12 hours after start, found every member's redial refused by the
// attestation server. It fetches a new token shortly before the current one
// expires, keeps a still-valid one when the fetch fails, and never gives an
// expired one.
type attTokens struct {
	fetch func(ctx context.Context) (string, int64, error)
	now   func() time.Time

	mu  sync.Mutex
	tok string
	exp time.Time
}

// Token implements ratls.TokenSource.
func (t *attTokens) Token(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if t.tok != "" && now.Before(t.exp.Add(-TokenRefreshBefore)) {
		return t.tok, nil
	}
	tok, exp, err := t.fetch(ctx)
	if err == nil && tok == "" {
		err = errors.New("vaultbind: no attestation token")
	}
	if err != nil {
		if t.tok != "" && now.Before(t.exp) {
			return t.tok, nil
		}
		return "", err
	}
	t.tok, t.exp = tok, tokenExpiry(exp, now)
	return t.tok, nil
}
