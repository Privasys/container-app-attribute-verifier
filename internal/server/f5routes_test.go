// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

func get(t *testing.T, url string) (int, []byte) {
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// The key set and the SD-JWT VC issuer metadata after the cut-off.
func TestF5KeyRoutes(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	h.srv.o.Pair = p
	// The key set: both halves of the pair, and the old key marked retired.
	code, body := get(t, h.http.URL+"/.well-known/jwks.json")
	var set struct {
		Keys []jose.JWK `json:"keys"`
	}
	if code != 200 || json.Unmarshal(body, &set) != nil || len(set.Keys) != 3 {
		t.Fatalf("jwks: %d %s", code, body)
	}
	if set.Keys[0].Kid != p.ES256.Kid || set.Keys[1].Kid != p.MLDSA.Kid || set.Keys[2].Status != "retired" || set.Keys[2].Kid != h.srv.o.Signer.Kid {
		t.Fatalf("jwks keys: %+v", set.Keys)
	}

	// The SD-JWT VC issuer metadata carries the same key set, so a third
	// party resolving the issuer finds both halves of the pair.
	code, body = get(t, h.http.URL+"/.well-known/jwt-vc-issuer")
	var meta struct {
		JWKS struct {
			Keys []jose.JWK `json:"keys"`
		} `json:"jwks"`
	}
	if code != 200 || json.Unmarshal(body, &meta) != nil || len(meta.JWKS.Keys) != 3 ||
		meta.JWKS.Keys[0].Kid != p.ES256.Kid || meta.JWKS.Keys[1].Kid != p.MLDSA.Kid || meta.JWKS.Keys[2].Status != "retired" {
		t.Fatalf("jwt-vc-issuer: %d %s", code, body)
	}
}

// TestPublicSurfaces pins the manifest: nothing is served in the clear on
// the gateway leg; every route, issuance included, stays sealed.
func TestPublicSurfaces(t *testing.T) {
	raw, err := os.ReadFile("../../privasys.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Surfaces *json.RawMessage `json:"surfaces"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Surfaces != nil {
		t.Fatalf("the manifest declares surfaces: %s", *m.Surfaces)
	}
}
