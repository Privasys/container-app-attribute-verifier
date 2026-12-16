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
	"strconv"
	"strings"
	"sync"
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

	mu      sync.Mutex
	dials   int
	block   chan struct{} // when set, a dial waits for it to close
	entered chan struct{} // when set, a dial signals it has started
}

func (f *fakeIV) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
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
	f.mu.Lock()
	f.dials++
	block, entered := f.block, f.entered
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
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
	if !errors.Is(err, ErrNoVerifiers) || !strings.Contains(err.Error(), ivpins.List) || iv.dialCount() != 0 {
		t.Fatalf("%v, %d dials", err, iv.dialCount())
	}
}

// Keys are cached by kid for under an hour; an older one is dialled again,
// and a failed re-dial drops the cache.
func TestCacheExpiryAndDropOnFailure(t *testing.T) {
	ctx := context.Background()
	iv := newIV(t)
	c := &clock{time.Unix(1_800_000_000, 0)}
	s := source(iv, c)
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dialCount() != 1 {
		t.Fatalf("first: %v, %d dials", err, iv.dialCount())
	}
	c.t = c.t.Add(MaxAge - time.Second)
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dialCount() != 1 {
		t.Fatalf("cached: %v, %d dials", err, iv.dialCount())
	}
	c.t = c.t.Add(time.Second)
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dialCount() != 2 {
		t.Fatalf("expired: %v, %d dials", err, iv.dialCount())
	}
	// A miss for another kid re-dials; when that dial fails, the key that
	// was still cached is gone too.
	iv.dialErr = errors.New("attestation server refused")
	if _, err := s.Key(ctx, "other"); err == nil || iv.dialCount() != 3 {
		t.Fatalf("failed dial: %v, %d dials", err, iv.dialCount())
	}
	if _, err := s.Key(ctx, iv.kid); err == nil || iv.dialCount() != 4 {
		t.Fatalf("the cache survived a failed re-dial: %v, %d dials", err, iv.dialCount())
	}
	iv.dialErr = nil
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dialCount() != 5 {
		t.Fatalf("recovery: %v, %d dials", err, iv.dialCount())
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

// An unknown kid is refused without a dial for NegativeTTL, then asked
// again; a failed round is not remembered as unknown.
func TestUnknownKidNegativeCache(t *testing.T) {
	ctx := context.Background()
	iv := newIV(t)
	c := &clock{time.Unix(1_800_000_000, 0)}
	s := source(iv, c)
	if _, err := s.Key(ctx, "made-up"); !errors.Is(err, ErrUnknownKid) || iv.dialCount() != 1 {
		t.Fatalf("first: %v, %d dials", err, iv.dialCount())
	}
	c.t = c.t.Add(NegativeTTL - time.Second)
	if _, err := s.Key(ctx, "made-up"); !errors.Is(err, ErrUnknownKid) || iv.dialCount() != 1 {
		t.Fatalf("remembered: %v, %d dials", err, iv.dialCount())
	}
	// The real kid was learnt on that dial and is served from the cache.
	if _, err := s.Key(ctx, iv.kid); err != nil || iv.dialCount() != 1 {
		t.Fatalf("real kid: %v, %d dials", err, iv.dialCount())
	}
	c.t = c.t.Add(time.Second)
	if _, err := s.Key(ctx, "made-up"); !errors.Is(err, ErrUnknownKid) || iv.dialCount() != 2 {
		t.Fatalf("after the TTL: %v, %d dials", err, iv.dialCount())
	}
	// A round that could not ask every pin does not mark the kid unknown.
	iv.dialErr = errors.New("down")
	if _, err := s.Key(ctx, "made-up-2"); err == nil || iv.dialCount() != 3 {
		t.Fatalf("failed round: %v, %d dials", err, iv.dialCount())
	}
	iv.dialErr = nil
	if _, err := s.Key(ctx, "made-up-2"); !errors.Is(err, ErrUnknownKid) || iv.dialCount() != 4 {
		t.Fatalf("after a failed round: %v, %d dials", err, iv.dialCount())
	}
}

// The negative cache holds at most NegativeMax kids; the oldest goes first.
func TestNegativeCacheBounded(t *testing.T) {
	ctx := context.Background()
	iv := newIV(t)
	c := &clock{time.Unix(1_800_000_000, 0)}
	s := source(iv, c)
	for i := 0; i <= NegativeMax; i++ {
		if _, err := s.Key(ctx, "kid-"+strconv.Itoa(i)); !errors.Is(err, ErrUnknownKid) {
			t.Fatal(err)
		}
	}
	if len(s.unknown) != NegativeMax || len(s.unknownQ) != NegativeMax {
		t.Fatalf("%d remembered", len(s.unknown))
	}
	n := iv.dialCount()
	s.Key(ctx, "kid-"+strconv.Itoa(NegativeMax)) // newest: still remembered
	if iv.dialCount() != n {
		t.Fatal("the newest unknown kid was dialled again")
	}
	s.Key(ctx, "kid-0") // oldest: evicted, so dialled
	if iv.dialCount() != n+1 {
		t.Fatal("the oldest unknown kid was not evicted")
	}
}

// A dial in progress holds no lock: a cached kid is answered meanwhile, and
// another miss for the same pin waits for that dial instead of dialling.
func TestDialOutsideTheLockAndSingleFlight(t *testing.T) {
	ctx := context.Background()
	iv := newIV(t)
	c := &clock{time.Unix(1_800_000_000, 0)}
	s := source(iv, c)
	if _, err := s.Key(ctx, iv.kid); err != nil {
		t.Fatal(err)
	}
	iv.mu.Lock()
	iv.block, iv.entered = make(chan struct{}), make(chan struct{}, 1)
	block, entered := iv.block, iv.entered
	iv.mu.Unlock()

	results := make(chan error, 2)
	go func() { _, err := s.Key(ctx, "made-up-a"); results <- err }()
	<-entered // the first dial is in progress and blocked

	done := make(chan error, 1)
	go func() { _, err := s.Key(ctx, iv.kid); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a cached kid waited behind a dial")
	}

	go func() { _, err := s.Key(ctx, "made-up-b"); results <- err }()
	// Give the second miss time to join the dial in progress (were it late,
	// it would dial again and the count below would show it).
	time.Sleep(200 * time.Millisecond)
	close(block)
	for i := 0; i < 2; i++ {
		if err := <-results; !errors.Is(err, ErrUnknownKid) {
			t.Fatal(err)
		}
	}
	if iv.dialCount() != 2 {
		t.Fatalf("%d dials, want 2 (one shared by both misses)", iv.dialCount())
	}
}
