// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package ivkey finds the key that signs an identity verifier's receipts
// (IVRs). The verifier never takes that key from the request, the control
// plane or a public JWKS: it dials an identity verifier named in its
// compiled list (ivpins) over RA-TLS through the manager's egress, has the
// Privasys attestation server confirm the quote (fresh challenge per dial),
// requires the leaf's app id (OID 4.1) to be the listed one, reads the
// JWKS over that same attested connection, and accepts a key only when
// SHA-256 of its SubjectPublicKeyInfo is exactly the value the leaf
// attests at OID 1.3.6.1.4.1.65230.5.4.3. Keys are cached by kid for at
// most an hour, and any failed re-dial drops the whole cache.
package ivkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/container-app-attribute-verifier/internal/ivpins"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// The OIDs read off an identity verifier's leaf.
const (
	OIDAppID      = "1.3.6.1.4.1.65230.4.1"
	OIDSigningKey = "1.3.6.1.4.1.65230.5.4.3"
)

// MaxAge is how long a key found on a dial is used before the verifier
// dials again.
const MaxAge = time.Hour

// JWKSPath is where an identity verifier serves its key set.
const JWKSPath = "/.well-known/jwks.json"

// ErrNoVerifiers means this binary pins no identity verifier, so no
// receipt can be accepted.
var ErrNoVerifiers = fmt.Errorf("ivkey: no identity verifier is pinned in this build (ivpins %s is empty); receipts are not accepted", ivpins.List)

// ErrUnknownKid means no pinned identity verifier attests a key with the
// receipt's kid.
var ErrUnknownKid = errors.New("ivkey: no pinned identity verifier attests a key with this kid")

// Attested is one verified connection to an identity verifier: the quote is
// already confirmed by the attestation server when the Dialer returns it.
type Attested interface {
	// OIDs gives the verified leaf's Privasys extension values as the
	// certificate carries them.
	OIDs() map[string][]byte
	// Get sends a GET over this same connection and returns the status and
	// body.
	Get(path string) (int, []byte, error)
	Close() error
}

// Dialer opens a verified connection to a pinned identity verifier.
type Dialer interface {
	Dial(ctx context.Context, pin ivpins.Pin) (Attested, error)
}

// Key is an identity verifier's attested receipt key.
type Key struct {
	Kid string
	Pub *ecdsa.PublicKey
	// AppIDHex is the identity verifier it was read from.
	AppIDHex string
}

// NegativeTTL is how long a kid no pinned identity verifier attests is
// refused without a dial.
const NegativeTTL = time.Minute

// NegativeMax bounds the unknown kids remembered; the oldest goes first.
const NegativeMax = 256

type entry struct {
	key Key
	at  time.Time
}

// flight is one dial of a pin in progress; callers that want the same pin
// meanwhile wait for its result instead of dialling again.
type flight struct {
	done chan struct{}
	key  *Key
	err  error
}

// Source finds and caches receipt keys. Dials happen outside its lock, one
// at a time per pin.
type Source struct {
	// Pins is the compiled list (ivpins.Accepted()).
	Pins []ivpins.Pin
	Dial Dialer
	Now  func() time.Time

	mu       sync.Mutex
	cache    map[string]entry     // kid -> attested key, younger than MaxAge
	unknown  map[string]time.Time // kid -> when it was found unknown
	flights  map[string]*flight   // pin app id -> dial in progress
	gen      uint64               // bumped when the cache is dropped
	unknownQ []string             // unknown kids, oldest first
}

// Key returns the attested key with kid, from the cache while it is younger
// than MaxAge, otherwise by dialling the pinned identity verifiers in order.
// A kid found unknown on a full round of dials is refused without a dial for
// NegativeTTL.
func (s *Source) Key(ctx context.Context, kid string) (*Key, error) {
	if len(s.Pins) == 0 {
		return nil, ErrNoVerifiers
	}
	if kid == "" {
		return nil, errors.New("ivkey: the receipt names no kid")
	}
	if s.Dial == nil {
		return nil, errors.New("ivkey: no dialer (not on the platform)")
	}
	s.mu.Lock()
	now := s.Now()
	s.sweep(now)
	if e, ok := s.cache[kid]; ok {
		s.mu.Unlock()
		k := e.key
		return &k, nil
	}
	if _, ok := s.unknown[kid]; ok {
		s.mu.Unlock()
		return nil, ErrUnknownKid
	}
	s.mu.Unlock()

	var errs []error
	for _, pin := range s.Pins {
		k, err := s.dialPin(ctx, pin)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", pin.AppIDHex, err))
			continue
		}
		if k.Kid == kid {
			return k, nil
		}
	}
	if len(errs) > 0 {
		// Not remembered as unknown: a pin that could not be asked may
		// attest it.
		return nil, fmt.Errorf("%w: %w", ErrUnknownKid, errors.Join(errs...))
	}
	s.mu.Lock()
	s.remember(kid, s.Now())
	s.mu.Unlock()
	return nil, ErrUnknownKid
}

// sweep drops expired cache and negative entries. s.mu is held.
func (s *Source) sweep(now time.Time) {
	for k, e := range s.cache {
		if now.Sub(e.at) >= MaxAge || now.Before(e.at) {
			delete(s.cache, k)
		}
	}
	keep := s.unknownQ[:0]
	for _, k := range s.unknownQ {
		at, ok := s.unknown[k]
		if ok && now.Sub(at) < NegativeTTL && !now.Before(at) {
			keep = append(keep, k)
		} else {
			delete(s.unknown, k)
		}
	}
	s.unknownQ = keep
}

// remember records kid as unknown, evicting the oldest past NegativeMax.
// s.mu is held.
func (s *Source) remember(kid string, now time.Time) {
	if s.unknown == nil {
		s.unknown = map[string]time.Time{}
	}
	if _, ok := s.unknown[kid]; ok {
		return
	}
	for len(s.unknownQ) >= NegativeMax {
		delete(s.unknown, s.unknownQ[0])
		s.unknownQ = s.unknownQ[1:]
	}
	s.unknown[kid] = now
	s.unknownQ = append(s.unknownQ, kid)
}

// dialPin returns pin's attested key, dialling it unless a dial of the same
// pin is already in progress, in which case it waits for that one. The lock
// is never held while dialling. A failed dial drops every cached key:
// nothing learnt from an earlier dial is trusted past a failure.
func (s *Source) dialPin(ctx context.Context, pin ivpins.Pin) (*Key, error) {
	s.mu.Lock()
	if f, ok := s.flights[pin.AppIDHex]; ok {
		s.mu.Unlock()
		select {
		case <-f.done:
			return f.key, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	if s.flights == nil {
		s.flights = map[string]*flight{}
	}
	s.flights[pin.AppIDHex] = f
	gen := s.gen
	s.mu.Unlock()

	f.key, f.err = s.fetch(ctx, pin)

	s.mu.Lock()
	delete(s.flights, pin.AppIDHex)
	if f.err != nil {
		s.cache = nil
		s.gen++
	} else if gen == s.gen {
		// Cached only when no failure dropped the cache meanwhile.
		if s.cache == nil {
			s.cache = map[string]entry{}
		}
		s.cache[f.key.Kid] = entry{key: *f.key, at: s.Now()}
		// A kid just learnt is no longer unknown.
		delete(s.unknown, f.key.Kid)
	}
	s.mu.Unlock()
	close(f.done)
	return f.key, f.err
}

// fetch dials pin and returns its attested key.
func (s *Source) fetch(ctx context.Context, pin ivpins.Pin) (*Key, error) {
	conn, err := s.Dial.Dial(ctx, pin)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	return attestedKey(conn, pin)
}

// attestedKey checks the leaf's app id against pin, reads the attested key
// digest, and returns the served key that matches it, the JWK by whose kid a
// receipt names it. That kid must appear once in the key set.
func attestedKey(conn Attested, pin ivpins.Pin) (*Key, error) {
	oids := conn.OIDs()
	app := fixed(oids[OIDAppID], 16)
	if app == nil || hex.EncodeToString(app) != pin.AppIDHex {
		return nil, errors.New("the leaf is not the pinned identity verifier's (OID 4.1)")
	}
	want := fixed(oids[OIDSigningKey], sha256.Size)
	if want == nil {
		return nil, errors.New("the leaf attests no receipt key (OID 5.4.3)")
	}
	status, body, err := conn.Get(JWKSPath)
	if err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("key set: status %d", status)
	}
	var set struct {
		Keys []jose.JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	for _, j := range set.Keys {
		k, err := matching(j, want, pin)
		if err != nil {
			continue
		}
		n := 0
		for _, o := range set.Keys {
			if o.Kid == k.Kid {
				n++
			}
		}
		if n != 1 {
			return nil, errors.New("the key set repeats the attested key's kid")
		}
		return k, nil
	}
	return nil, errors.New("the key set serves no key matching the attested digest")
}

// matching returns j as a Key when it is an ES256 P-256 key whose SPKI
// digest is exactly want.
func matching(j jose.JWK, want []byte, pin ivpins.Pin) (*Key, error) {
	if j.Kid == "" || j.Kty != "EC" || (j.Alg != "" && j.Alg != jose.AlgES256) {
		return nil, errors.New("the receipt key is not an ES256 key with a kid")
	}
	pub, err := j.Public()
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("the receipt key is not an EC key")
	}
	spki, err := x509.MarshalPKIXPublicKey(ec)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(spki)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return nil, errors.New("the served key is not the one the leaf attests (OID 5.4.3)")
	}
	return &Key{Kid: j.Kid, Pub: ec, AppIDHex: pin.AppIDHex}, nil
}

// Connect is how a connection is opened: the manager's
// EgressIdentity.ConnectCompat on the platform.
type Connect func(host string, port int, opts *ratls.Options) (*ratls.Client, error)

// RATLS is the platform Dialer: an RA-TLS connection through the manager's
// egress, challenge attestation (a fresh context on every dial), the quote
// confirmed by every Privasys attestation server listed, a production image
// only.
type RATLS struct {
	Connect Connect
	// Tokens is the verifier's attestation-server bearer source (the same
	// one its vault connections use).
	Tokens  ratls.TokenSource
	Timeout time.Duration
}

// Policy is the verification policy for an identity verifier's quote. The
// app id is checked by the caller against the pin.
func (d RATLS) Policy() (*ratls.VerificationPolicy, error) {
	if d.Tokens == nil {
		return nil, errors.New("ivkey: no attestation-server token source")
	}
	return &ratls.VerificationPolicy{
		TEE:               ratls.TeeTypeTDX,
		QuoteVerification: ratls.QuoteVerification{Base: ratls.PrivasysServers(d.Tokens)},
	}, nil
}

// Dial implements Dialer.
func (d RATLS) Dial(ctx context.Context, pin ivpins.Pin) (Attested, error) {
	if d.Connect == nil {
		return nil, errors.New("ivkey: no manager connection (not on the platform)")
	}
	pol, err := d.Policy()
	if err != nil {
		return nil, err
	}
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	c, err := d.Connect(pin.Host, pin.Port, &ratls.Options{
		ServerName: pin.Host, Attestation: ratls.AttestationChallenge, Timeout: timeout,
	})
	if err != nil {
		return nil, err
	}
	info, err := c.VerifyCertificate(pol)
	if err != nil {
		c.Close()
		return nil, err
	}
	oids := map[string][]byte{}
	for _, e := range info.CustomOids {
		oids[e.OID] = e.Value
	}
	return &ratlsConn{c: c, host: pin.Host, oids: oids}, nil
}

// fixed returns an extension value of n bytes, raw or wrapped in a DER
// OCTET STRING; nil for anything else.
func fixed(v []byte, n int) []byte {
	if len(v) == n {
		return v
	}
	var inner []byte
	if rest, err := asn1.Unmarshal(v, &inner); err == nil && len(rest) == 0 && len(inner) == n {
		return inner
	}
	return nil
}

type ratlsConn struct {
	c    *ratls.Client
	host string
	oids map[string][]byte
}

func (r *ratlsConn) OIDs() map[string][]byte { return r.oids }

func (r *ratlsConn) Get(path string) (int, []byte, error) {
	resp, err := r.c.HTTPDo(http.MethodGet, path, r.host, nil, "")
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

func (r *ratlsConn) Close() error { return r.c.Close() }
