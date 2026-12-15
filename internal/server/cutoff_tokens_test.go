// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

// afterCutOff rebuilds the harness's server as main does after the cut-off:
// the old signer retired (every signature refused), the derived pair, and
// the verifier's own token key.
func afterCutOff(t *testing.T, h *harness, tokens bool) {
	t.Helper()
	o := h.srv.o
	o.Signer.Gate = func() error { return errors.New("retired") }
	o.Pair = testPair(t)
	o.TokenSigner = nil
	if tokens {
		k, err := keys.LoadSigner(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		o.TokenSigner = k
	}
	srv, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.providers["google"].JWKSURL = h.idp.srv.URL
	srv.mu.Unlock()
	srv.mailCodes.Sender = h.mail
	h.http.Close()
	h.srv = srv
	h.http = httptest.NewServer(srv.Handler())
	t.Cleanup(h.http.Close)
}

// Dev 2026-12-15: after the cut-off POST /challenge answered 500, because
// challenges were signed with the retired key.
func TestChallengeAndMailCodeAfterCutOff(t *testing.T) {
	h := newHarness(t)
	afterCutOff(t, h, false)
	resp, err := http.Post(h.http.URL+"/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 500 {
		t.Fatalf("without a token key: /challenge %d, want the 500 seen on dev", resp.StatusCode)
	}

	h = newHarness(t)
	afterCutOff(t, h, true)
	h.post("/configure", map[string]any{"issuer": "https://av.test"}, 200)
	h.srv.mailCodes.Sender = h.mail
	w := newWallet(t, h.wp)
	ch := h.challenge()
	msg, _ := MailStartMessage("bob@example.com", ch)
	hb, db := w.sign(t, msg)
	start := h.post("/mail/start", map[string]any{"email": "bob@example.com", "holder": hb, "device": db, "wia": w.wia, "challenge": ch}, 200)
	tok := start["mail_token"].(string)
	h.attest(w, "mail_code", map[string]any{"email": "bob@example.com", "code": h.mail.code, "mail_token": tok}, 200)
}
