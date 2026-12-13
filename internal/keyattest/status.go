// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keyattest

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

// GoogleStatusURL is Google's attestation certificate status list.
const GoogleStatusURL = "https://android.googleapis.com/attestation/status"

// StatusMaxAge is how old the copy of the list may be before every Android
// check fails: Google revokes leaked device keys there, so a check that
// cannot see the list cannot tell a leaked key from a good one.
const StatusMaxAge = 24 * time.Hour

const statusMaxBytes = 16 << 20

// GoogleStatus holds a copy of Google's status list, refreshed by the
// caller (hourly).
type GoogleStatus struct {
	URL    string
	Client *http.Client
	Now    func() time.Time

	mu      sync.RWMutex
	revoked map[string]bool
	at      time.Time
}

func (g *GoogleStatus) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Refresh fetches the list. On failure the previous copy is kept, and ages.
func (g *GoogleStatus) Refresh(ctx context.Context) error {
	url := g.URL
	if url == "" {
		url = GoogleStatusURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-cache")
	c := g.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("keyattest: status list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("keyattest: status list: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, statusMaxBytes+1))
	if err != nil || len(raw) > statusMaxBytes {
		return errors.New("keyattest: status list unreadable or too large")
	}
	m, err := ParseStatus(raw)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.revoked, g.at = m, g.now()
	g.mu.Unlock()
	return nil
}

// ParseStatus reads the list: {"entries": {"<serial hex>": {"status":
// "REVOKED" | "SUSPENDED", ...}}}. Both statuses count as revoked.
func ParseStatus(raw []byte) (map[string]bool, error) {
	var doc struct {
		Entries map[string]struct {
			Status string `json:"status"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Entries == nil {
		return nil, errors.New("keyattest: the status list does not parse")
	}
	m := make(map[string]bool, len(doc.Entries))
	for serial, e := range doc.Entries {
		if e.Status == "REVOKED" || e.Status == "SUSPENDED" {
			m[normSerial(serial)] = true
		}
	}
	return m, nil
}

// Revoked answers from the copy, or errs when the copy is missing or older
// than StatusMaxAge.
func (g *GoogleStatus) Revoked(serialHex string) (bool, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.revoked == nil || g.now().Sub(g.at) > StatusMaxAge {
		return false, errors.New("keyattest: no recent copy of Google's status list")
	}
	return g.revoked[normSerial(serialHex)], nil
}

func normSerial(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// StatusAlertAge is when the copy's age should raise an alert (Security,
// 2026-12-13), well before StatusMaxAge stops Android issuance.
const StatusAlertAge = 2 * time.Hour

// Age is how old the copy is, and false when there is none.
func (g *GoogleStatus) Age() (time.Duration, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.revoked == nil {
		return 0, false
	}
	return g.now().Sub(g.at), true
}

// Run refreshes the list now and then every interval until ctx ends, and
// calls alert whenever the copy is missing or older than StatusAlertAge,
// so the 24-hour stop never comes as a surprise.
func (g *GoogleStatus) Run(ctx context.Context, interval time.Duration, alert func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		err := g.Refresh(ctx)
		if age, ok := g.Age(); !ok || age > StatusAlertAge {
			if err == nil {
				err = errors.New("no fresh copy")
			}
			if alert != nil {
				alert(fmt.Errorf("keyattest: Google's attestation status list is stale (age %s): %w", age, err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
