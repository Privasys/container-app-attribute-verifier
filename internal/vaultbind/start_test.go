// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

func leafWith(t *testing.T, app, digest []byte, wrap bool) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	val := func(b []byte) []byte {
		if !wrap {
			return b
		}
		w, _ := asn1.Marshal(b)
		return w
	}
	var exts []pkix.Extension
	if app != nil {
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 4, 1}, Value: val(app)})
	}
	if digest != nil {
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 4, 2}, Value: val(digest)})
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "av"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: exts}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSelfFromLeaf(t *testing.T) {
	app, _ := hex.DecodeString(appID)
	dig, _ := hex.DecodeString(img)
	for _, wrap := range []bool{false, true} {
		s, err := SelfFromLeaf(leafWith(t, app, dig, wrap))
		if err != nil || s.AppIDHex != appID || s.ImageDigestHex != img {
			t.Fatalf("wrap %v: %+v %v", wrap, s, err)
		}
	}
	for _, bad := range [][]byte{leafWith(t, app, nil, false), leafWith(t, nil, dig, false), leafWith(t, app[:8], dig, false), []byte("junk")} {
		if _, err := SelfFromLeaf(bad); err == nil {
			t.Fatal("a leaf without both values accepted")
		}
	}
}

type ident struct{}

func (ident) AppIdentity(context.Context) (string, string, string, error) {
	return "id", "ch", "ev", nil
}

func TestFetchGrant(t *testing.T) {
	var got *http.Request
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["kind"] == "f5-hmac" {
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"error":"the f5-hmac key is not available in this environment yet"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"grant":"g","handle":"apps.privasys.org/` + appID + `/anchors/status-ab","app_id_hex":"` + appID + `","constellation":{"id":"c","endpoints":["a:1","b:2","c:3"],"mrenclave":"` + strings.Repeat("ab", 32) + `","threshold":2},"attestation_token":"t"}`))
	}))
	defer srv.Close()
	g, err := FetchGrant(context.Background(), srv.Client(), srv.URL+"/", "304e0fe6-x", ident{}, KindAnchor, "status-ab")
	if err != nil || g.Grant != "g" || len(g.Constellation.Endpoints) != 3 || g.AttestationToken != "t" {
		t.Fatalf("%+v %v", g, err)
	}
	if got.URL.Path != "/api/v1/apps/304e0fe6-x/tee-keys/grant" || got.Header.Get("X-Privasys-App-Evidence") != "ev" || body["name"] != "status-ab" {
		t.Fatalf("request %s %v %v", got.URL.Path, got.Header, body)
	}
	if _, err := FetchGrant(context.Background(), srv.Client(), srv.URL, "x", ident{}, KindF5HMAC, F5Name); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("refusal: %v", err)
	}
}

type km struct {
	held    bool
	down    bool
	created [][]byte
	fail    bool
}

func (k *km) GetPolicyRaw(context.Context, string) (json.RawMessage, uint32, error) {
	switch {
	case k.down:
		return nil, 0, errors.New("unreachable")
	case k.held:
		return json.RawMessage(`{}`), 1, nil
	}
	return nil, 0, &vault.ErrVaultError{Message: "key not found"}
}

func (k *km) CreateKey(_ context.Context, _ string, m []byte, _ string) (uint64, error) {
	if k.fail {
		return 0, errors.New("refused")
	}
	k.created = append(k.created, m)
	k.held = true
	return 0, nil
}

func TestPlanAndCreate(t *testing.T) {
	ctx := context.Background()
	// Nobody holds either key: both are missing, nothing is created yet.
	a, b, c := &km{}, &km{}, &km{}
	ms := []keyMember{a, b, c}
	missing, err := plan(ctx, ms, 3, []string{"f5", "anchor"})
	if err != nil || len(missing) != 2 || len(a.created) != 0 {
		t.Fatalf("%v %v", missing, err)
	}
	// create puts the same material on every member.
	if err := create(ctx, ms, "f5", "g", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.created[0], b.created[0]) || !bytes.Equal(b.created[0], c.created[0]) {
		t.Fatal("not the same material on every member")
	}
	// Everyone holds it: nothing missing.
	if missing, err := plan(ctx, ms, 3, []string{"f5"}); err != nil || len(missing) != 0 {
		t.Fatalf("existing key: %v %v", missing, err)
	}
	// Partial: refused.
	if _, err := plan(ctx, []keyMember{&km{held: true}, &km{}, &km{}}, 3, []string{"f5"}); err == nil {
		t.Fatal("partial key accepted")
	}
	// A member down, or missing from the verified set: no plan at all.
	if _, err := plan(ctx, []keyMember{&km{}, &km{down: true}, &km{}}, 3, []string{"f5"}); err == nil {
		t.Fatal("planned with a member down")
	}
	if _, err := plan(ctx, []keyMember{&km{}, &km{}}, 3, []string{"f5"}); err == nil {
		t.Fatal("planned with an unverified member")
	}
	// A failed create is reported as partial.
	if err := create(ctx, []keyMember{&km{}, &km{fail: true}, &km{}}, "f5", "g", []byte{1}); err == nil || !strings.Contains(err.Error(), "partial") {
		t.Fatalf("failed create: %v", err)
	}
}

// Missing keys are created only with the owner's approval of exactly the
// statement; without an approver, they stop issuance and name the group.
func TestGenesisNeedsTheOwner(t *testing.T) {
	ctx := context.Background()
	st := GenesisStatement{Handles: []string{"h1", "h2"}, ConstellationID: "grp", MRENCLAVE: "ab", AppID: "304e0fe6-2f80-473a-a8c7-68916de8db65", ImageDigest: img}
	err := requireGenesis(ctx, nil, st)
	if !errors.Is(err, ErrKeysMissing) || !strings.Contains(err.Error(), "grp") || !strings.Contains(err.Error(), "h1, h2") {
		t.Fatalf("no approver: %v", err)
	}
	if err := requireGenesis(ctx, func(context.Context, GenesisStatement) error { return errors.New("declined") }, st); !errors.Is(err, ErrKeysMissing) {
		t.Fatalf("declined: %v", err)
	}
	var seen GenesisStatement
	if err := requireGenesis(ctx, func(_ context.Context, s GenesisStatement) error { seen = s; return nil }, st); err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen.Handles, ",") != "h1,h2" || seen.ConstellationID != "grp" || seen.ImageDigest != img {
		t.Fatalf("approver saw %+v", seen)
	}
}

func TestHandlesAndR(t *testing.T) {
	if expectedHandle(appID, KindF5HMAC, F5Name) != "apps.privasys.org/"+appID+"/f5/derive" ||
		expectedHandle(appID, KindAnchor, "status-ab") != "apps.privasys.org/"+appID+"/anchors/status-ab" {
		t.Fatal("handles")
	}
	if R(3) != 2 || R(4) != 3 || R(5) != 3 {
		t.Fatal("R")
	}
}
