// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/ivkey"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
	"github.com/Privasys/container-app-attribute-verifier/internal/proof"
	"github.com/Privasys/container-app-attribute-verifier/internal/sources"
)

type testIV struct {
	priv *ecdsa.PrivateKey
	doc  string // doc.doc_expiry; "" is 2031-08-01
}

func (iv testIV) Key(ctx context.Context, kid string) (*ivkey.Key, error) {
	if kid != "iv1" {
		return nil, ivkey.ErrUnknownKid
	}
	return &ivkey.Key{Kid: kid, Pub: &iv.priv.PublicKey, AppIDHex: "0123456789abcdef0123456789abcdef"}, nil
}

// receipt signs an IVR for w's device with the given fields and returns it
// with the material the wallet sends.
func (iv testIV) receipt(t *testing.T, w *wallet, jti string, fields map[string]string) map[string]any {
	commitments := map[string]any{}
	opened := map[string]any{}
	for f, v := range fields {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		h := sha256.New()
		h.Write([]byte(v))
		h.Write(salt)
		commitments[f] = jose.B64(h.Sum(nil))
		opened[f] = map[string]any{"value": v, "salt": jose.B64(salt)}
	}
	now := time.Now()
	docExpiry := iv.doc
	if docExpiry == "" {
		docExpiry = "2031-08-01"
	}
	claims := map[string]any{
		"v": 1, "jti": jti, "measurement": "sha256:iv", "verifier_id": "privasys-identity",
		"holder_binding":    holder.DeviceBinding(jose.SEC1(&w.device.PublicKey)),
		"holder_commitment": w.commitment(),
		"doc":               map[string]any{"passive_auth": true, "chip_auth": true, "doc_expiry": docExpiry},
		"biometric":         map[string]any{"face_match": true, "liveness_score": 0.97},
		"commitments":       commitments,
		"iat":               now.Unix(), "exp": now.Add(180 * 24 * time.Hour).Unix(),
	}
	hb, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": sources.IVRTyp, "kid": "iv1"})
	pb, _ := json.Marshal(claims)
	in := jose.B64(hb) + "." + jose.B64(pb)
	sig, err := jose.SignES256Raw(iv.priv, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"ivr": in + "." + jose.B64(sig), "fields": opened, "include_picture": false}
}

var ivrFields = map[string]string{
	"given_name": "Zebedee", "family_name": "Quillfeather", "birthdate": "1987-03-09",
	"nationality": "GBR", "document_number": "X99887766", "doc_expiry": "2031-08-01",
}

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *lockedBuffer {
	b := &lockedBuffer{}
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return b
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestIVRAttestIssuesDocumentAttributes(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	h.srv.o.Pair = p
	h.post("/configure", map[string]any{"issuer": "https://av.test"}, 200)
	iv := testIV{priv: mustP256(t)}
	w := newWallet(t, h.wp)

	// Without a key source receipts are refused.
	h.attest(w, "ivr", iv.receipt(t, w, "jti-a", ivrFields), 422)
	h.srv.o.IVKeys = iv

	logs := captureLog(t)
	material := iv.receipt(t, w, "jti-a", ivrFields)
	out := h.attest(w, "ivr", material, 200)
	// Neither a value nor a salt appears in any log line written during the
	// attest, nor the receipt itself.
	logged := logs.String()
	for name, f := range material["fields"].(map[string]any) {
		fm := f.(map[string]any)
		if strings.Contains(logged, fm["value"].(string)) || strings.Contains(logged, fm["salt"].(string)) {
			t.Fatalf("the log carries the value or salt of %s: %s", name, logged)
		}
	}
	if strings.Contains(logged, material["ivr"].(string)) {
		t.Fatal("the log carries the receipt")
	}

	ps := proofsOf(t, out)
	for attr, want := range map[string]any{"given_name_id": "Zebedee", "family_name_id": "Quillfeather",
		"birthdate_id": "1987-03-09", "nationality_id": "GBR", "document_number": "X99887766",
		"doc_expiry": "2031-08-01", "age_over_18": true, "age_over_21": true} {
		if ps[attr] == nil || ps[attr]["value"] != want || ps[attr]["method"] != "proven" || ps[attr]["source"] != sources.IVRSource {
			t.Fatalf("%s: %v", attr, ps[attr])
		}
	}
	raw := sourceOf(t, out)
	v, err := proof.VerifySource(raw, p.Pinned(), "https://av.test", time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	if sources.EvidenceIVRJTI(v.Evidence) != "jti-a" || v.Evidence["doc_expiry"] != "2031-08-01" {
		t.Fatalf("evidence %v", v.Evidence)
	}
	// exp: the receipt's own exp (180 days) is earlier than the document's.
	if v.Exp.After(time.Now().Add(180*24*time.Hour)) || !v.Exp.After(time.Now()) {
		t.Fatalf("exp %v", v.Exp)
	}

	// Credentials from it carry the document attributes.
	r := newCredReq(t, h, w, raw, 1)
	h.post("/oid4vci/credential", r.body, 200)

	// The daily cap counts the receipt, not the source proof: a second
	// /attest with the same receipt gives a new source proof, whose
	// credentials share the receipt's count.
	second := sourceOf(t, h.attest(w, "ivr", iv.receipt(t, w, "jti-a", ivrFields), 200))
	if string(second) == string(raw) {
		t.Fatal("the same source proof twice")
	}
	issued := 1
	for ; issued+2 <= oid4vci.DailyCap; issued += 2 {
		h.post("/oid4vci/credential", newCredReq(t, h, w, second, 2).body, 200)
	}
	for ; issued < oid4vci.DailyCap; issued++ {
		h.post("/oid4vci/credential", newCredReq(t, h, w, second, 1).body, 200)
	}
	if out := h.post("/oid4vci/credential", newCredReq(t, h, w, raw, 1).body, 403); out["error"] != "credential_request_denied" {
		t.Fatalf("over the receipt's cap: %v", out)
	}
	// Another receipt (another document check) has its own count.
	other := sourceOf(t, h.attest(w, "ivr", iv.receipt(t, w, "jti-b", ivrFields), 200))
	h.post("/oid4vci/credential", newCredReq(t, h, w, other, 1).body, 200)

	// A rebind to a new phone keeps the receipt jti, so it keeps the count.
	w2 := &wallet{hk: w.hk, salt: w.salt}
	nw := newWallet(t, h.wp)
	w2.device, w2.wia = nw.device, nw.wia
	var obj any
	_ = json.Unmarshal(raw, &obj)
	rebound := sourceOf(t, h.attest(w2, "proof", map[string]any{"proof": obj}, 200))
	rv, err := proof.VerifySource(rebound, p.Pinned(), "https://av.test", time.Now(), true)
	if err != nil || sources.EvidenceIVRJTI(rv.Evidence) != "jti-a" || rv.Exp.After(v.Exp) {
		t.Fatalf("rebound: %v %v", rv, err)
	}
	h.post("/oid4vci/credential", newCredReq(t, h, w2, rebound, 1).body, 403)

	// The capture saw the credential requests' lines, and no value or salt
	// anywhere in the test.
	all := logs.String()
	if !strings.Contains(all, "oid4vci: credential request") {
		t.Fatalf("the log capture saw nothing: %q", all)
	}
	for _, v := range ivrFields {
		if strings.Contains(all, v) {
			t.Fatalf("the log carries a value: %s", all)
		}
	}
}

// A receipt read on another phone, or for another holder, is refused.
func TestIVRAttestBindings(t *testing.T) {
	h := newHarness(t)
	h.srv.o.Pair = testPair(t)
	h.post("/configure", map[string]any{"issuer": "https://av.test"}, 200)
	iv := testIV{priv: mustP256(t)}
	h.srv.o.IVKeys = iv
	w := newWallet(t, h.wp)
	material := iv.receipt(t, w, "jti-a", ivrFields)
	h.attest(newWallet(t, h.wp), "ivr", material, 422)
	// Same device, another holder key.
	other := &wallet{hk: mustP256(t), salt: w.salt, device: w.device, wia: w.wia}
	h.attest(other, "ivr", iv.receipt(t, w, "jti-a", ivrFields), 422)
	// A field sent twice is refused before anything is checked.
	ch := h.challenge()
	dup := `{"ivr":"a.b.c","fields":{"sex":{"value":"F","salt":"x"},"sex":{"value":"M","salt":"y"}}}`
	var mat any
	_ = json.Unmarshal([]byte(dup), &mat)
	msg, _ := AttestMessage("ivr", mat, ch)
	hb, db := w.sign(t, msg)
	body := `{"kind":"ivr","material":` + dup + `,"holder":` + mustJSON(hb) + `,"device":` + mustJSON(db) +
		`,"wia":"` + w.wia + `","challenge":"` + ch + `"}`
	resp, err := http.Post(h.http.URL+"/attest", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var e map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&e)
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(e["error"].(string), "repeats a member") {
		t.Fatalf("duplicate field: %d %v", resp.StatusCode, e)
	}
}

// Before the F5 release there is no source proof to carry a document, so
// receipts are refused.
func TestIVRBeforeCutOffRefused(t *testing.T) {
	h := newHarness(t)
	iv := testIV{priv: mustP256(t)}
	h.srv.o.IVKeys = iv
	w := newWallet(t, h.wp)
	h.attest(w, "ivr", iv.receipt(t, w, "jti-a", ivrFields), 400)
}

func mustP256(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A receipt for an expired document yields no proof (so no credential); a
// document that expires later this month is refused the same way, never
// with a server error.
func TestIVRExpiredDocumentRefused(t *testing.T) {
	h := newHarness(t)
	h.srv.o.Pair = testPair(t)
	h.post("/configure", map[string]any{"issuer": "https://av.test"}, 200)
	w := newWallet(t, h.wp)
	now := time.Now().UTC()
	yesterday := now.AddDate(0, 0, -1).Format(time.DateOnly)
	iv := testIV{priv: mustP256(t), doc: yesterday}
	h.srv.o.IVKeys = iv
	out := h.attest(w, "ivr", iv.receipt(t, w, "jti-x", ivrFields), 422)
	if out["error"] != sources.ErrIVRDocExpired.Error() || out["proofs"] != nil {
		t.Fatalf("expired document: %v", out)
	}
	// The last day of this month, unless that is today (then it is the
	// expiry-day case, which the unit test covers).
	last := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, time.UTC)
	if last.Format(time.DateOnly) != now.Format(time.DateOnly) {
		iv.doc = last.Format(time.DateOnly)
		h.srv.o.IVKeys = iv
		out = h.attest(w, "ivr", iv.receipt(t, w, "jti-y", ivrFields), 422)
		if !strings.Contains(out["error"].(string), "expiring this month") {
			t.Fatalf("document expiring this month: %v", out)
		}
	}
}
