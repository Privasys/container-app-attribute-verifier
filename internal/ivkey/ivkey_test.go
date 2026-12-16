// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package ivkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/container-app-attribute-verifier/internal/ivpins"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

const appHex = "0123456789abcdef0123456789abcdef"

var pin = ivpins.Pin{AppIDHex: appHex, Host: "iv.example.org", Port: 443}

// fakeIV is an identity verifier as the dial would find it.
type fakeIV struct {
	key     *ecdsa.PrivateKey
	kid     string
	appID   []byte // OID 4.1 value
	digest  []byte // OID 5.4.3 value; nil leaves it out
	served  []jose.JWK
	status  int
	dialErr error
	dials   int
}

func newIV(t *testing.T) *fakeIV {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	d := sha256.Sum256(spki)
	app, _ := hex.DecodeString(appHex)
	iv := &fakeIV{key: k, kid: jose.B64(d[:16]), appID: app, digest: d[:], status: 200}
	j := jose.ECJWK(&k.PublicKey)
	j.Kid, j.Alg, j.Use = iv.kid, "ES256", "sig"
	iv.served = []jose.JWK{j}
	return iv
}

func (f *fakeIV) Dial(ctx context.Context, p ivpins.Pin) (Attested, error) {
	f.dials++
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	oids := map[string][]byte{OIDAppID: f.appID}
	if f.digest != nil {
		oids[OIDSigningKey] = f.digest
	}
	return &fakeConn{iv: f, oids: oids}, nil
}

type fakeConn struct {
	iv   *fakeIV
	oids map[string][]byte
}

func (c *fakeConn) OIDs() map[string][]byte { return c.oids }
func (c *fakeConn) Get(path string) (int, []byte, error) {
	if path != JWKSPath {
		return 404, nil, nil
	}
	b, _ := json.Marshal(map[string]any{"keys": c.iv.served})
	return c.iv.status, b, nil
}
func (c *fakeConn) Close() error { return nil }

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func source(iv *fakeIV, c *clock) *Source {
	return &Source{Pins: []ivpins.Pin{pin}, Dial: iv, Now: c.now}
}

func TestKeyMatchesKidAndAttestedDigest(t *testing.T) {
	iv := newIV(t)
	c := &clock{time.Unix(1_800_000_000, 0)}
	s := source(iv, c)
	k, err := s.Key(context.Background(), iv.kid)
	if err != nil {
		t.Fatal(err)
	}
	if k.Kid != iv.kid || !k.Pub.Equal(&iv.key.PublicKey) || k.AppIDHex != appHex {
		t.Fatalf("key: %+v", k)
	}
	// The digest may also come wrapped in a DER OCTET STRING.
	wrapped, _ := asn1.Marshal(iv.digest)
	iv.digest = wrapped
	if _, err := source(iv, c).Key(context.Background(), iv.kid); err != nil {
		t.Fatalf("wrapped digest: %v", err)
	}
}

func TestKeyRefusals(t *testing.T) {
	ctx := context.Background()
	c := &clock{time.Unix(1_800_000_000, 0)}
	cases := map[string]func(iv *fakeIV){
		"wrong app id": func(iv *fakeIV) { iv.appID[0] ^= 1 },
		"no app id":    func(iv *fakeIV) { iv.appID = nil },
		"missing OID":  func(iv *fakeIV) { iv.digest = nil },
		"short OID":    func(iv *fakeIV) { iv.digest = iv.digest[:31] },
		"another key attested": func(iv *fakeIV) {
			d := append([]byte(nil), iv.digest...)
			d[0] ^= 1
			iv.digest = d
		},
		"served key is not attested": func(iv *fakeIV) {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			j := jose.ECJWK(&other.PublicKey)
			j.Kid = iv.kid
			iv.served = []jose.JWK{j}
		},
		"kid served twice": func(iv *fakeIV) { iv.served = append(iv.served, iv.served[0]) },
		"key set error":    func(iv *fakeIV) { iv.status = 500 },
		"dial fails":       func(iv *fakeIV) { iv.dialErr = errors.New("quote refused") },
	}
	for name, spoil := range cases {
		iv := newIV(t)
		spoil(iv)
		if k, err := source(iv, c).Key(ctx, iv.kid); err == nil {
			t.Fatalf("%s: accepted %+v", name, k)
		}
	}
	// A kid the attested verifier does not serve is unknown.
	iv := newIV(t)
	if _, err := source(iv, c).Key(ctx, "someone-else"); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("unknown kid: %v", err)
	}
}

// An empty compiled list refuses every receipt with a clear error, and
// never dials.
func TestNoPinsRefuses(t *testing.T) {
	iv := newIV(t)
	s := &Source{Dial: iv, Now: time.Now}
	_, err := s.Key(context.Background(), iv.kid)
	if !errors.Is(err, ErrNoVerifiers) || !strings.Contains(err.Error(), ivpins.List) || iv.dials != 0 {
		t.Fatalf("%v, %d dials", err, iv.dials)
	}
}

// Keys are cached by kid for under an hour; an older one is dialled again,
// and a failed re-dial drops the cache.
func TestCacheExpiryAndDropOnFailure(t *testing.T) {
	ctx := context.Background()
	iv := newIV(t)
	c := &clock{time.Unix(1_800_000_000, 0)}
	s := source(iv, c)
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dials != 1 {
		t.Fatalf("first: %v, %d dials", err, iv.dials)
	}
	c.t = c.t.Add(MaxAge - time.Second)
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dials != 1 {
		t.Fatalf("cached: %v, %d dials", err, iv.dials)
	}
	c.t = c.t.Add(time.Second)
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dials != 2 {
		t.Fatalf("expired: %v, %d dials", err, iv.dials)
	}
	// A miss for another kid re-dials; when that dial fails, the key that
	// was still cached is gone too.
	iv.dialErr = errors.New("attestation server refused")
	if _, err := s.Key(ctx, "other"); err == nil || iv.dials != 3 {
		t.Fatalf("failed dial: %v, %d dials", err, iv.dials)
	}
	if _, err := s.Key(ctx, iv.kid); err == nil || iv.dials != 4 {
		t.Fatalf("the cache survived a failed re-dial: %v, %d dials", err, iv.dials)
	}
	iv.dialErr = nil
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dials != 5 {
		t.Fatalf("recovery: %v, %d dials", err, iv.dials)
	}
}

// The platform dialer's policy: TDX, every Privasys attestation server,
// production images only; no token source, no policy.
func TestRATLSPolicy(t *testing.T) {
	if _, err := (RATLS{}).Policy(); err == nil {
		t.Fatal("a policy without an attestation-server token")
	}
	if _, err := (RATLS{}).Dial(context.Background(), pin); err == nil {
		t.Fatal("dialled without a manager connection")
	}
	p, err := (RATLS{Tokens: ratls.StaticToken("t")}).Policy()
	if err != nil || p.TEE != ratls.TeeTypeTDX || len(p.QuoteVerification.Base) != 1 ||
		p.QuoteVerification.Base[0].URL != ratls.PrivasysAttestationServer || p.AllowDebugImages {
		t.Fatalf("policy %+v: %v", p, err)
	}
}
