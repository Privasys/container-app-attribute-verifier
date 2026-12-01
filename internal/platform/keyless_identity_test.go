package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The control-plane identity comes from the manager's key-free route: the
// app never holds its identity key. The old two calls are used only on a
// runtime without that route.
func TestAppIdentityAsksTheKeyFreeRouteFirst(t *testing.T) {
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	var paths []string
	keyless := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/egress-header-identity":
			if !keyless {
				http.NotFound(w, r)
				return
			}
			var body struct {
				Challenge string `json:"challenge"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			if c, _ := base64.RawURLEncoding.DecodeString(body.Challenge); len(c) != 32 {
				t.Errorf("challenge of %d bytes", len(c))
			}
			json.NewEncoder(w).Encode(map[string]string{
				"cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
				"quote":    base64.RawURLEncoding.EncodeToString([]byte("QUOTE")),
			})
		default:
			http.Error(w, "legacy", http.StatusTeapot)
		}
	}))
	defer srv.Close()
	m := NewManager(srv.URL, "app", "tok")

	identity, challenge, evidence, err := m.AppIdentity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if identity != base64.StdEncoding.EncodeToString(der) || evidence != base64.StdEncoding.EncodeToString([]byte("QUOTE")) {
		t.Errorf("identity %q evidence %q", identity, evidence)
	}
	if c, _ := base64.StdEncoding.DecodeString(challenge); len(c) != 32 {
		t.Errorf("challenge %q", challenge)
	}
	if len(paths) != 1 {
		t.Errorf("calls: %v", paths)
	}

	keyless, paths = false, nil
	if _, _, _, err := m.AppIdentity(context.Background()); err == nil {
		t.Fatal("the legacy stub answers 418, so this must fail")
	}
	if len(paths) != 2 || paths[1] != "/api/v1/egress-identity" {
		t.Errorf("an older runtime did not get the old flow: %v", paths)
	}
}
