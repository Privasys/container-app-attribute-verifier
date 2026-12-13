// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// POST /status/revoke: privasys.id asks the verifier to revoke status
// indices (F5 section 7), on device removal, app removal and key swap.
// The request names indices only, never an app, account or device, so the
// verifier's "no record of which app" holds across revocation.
//
// The body is one compact JWS (Content-Type application/jwt), typ
// RevokeTyp, header exactly {alg ES256, typ, kid}, signed by a key in the
// configured revocation_jwks: privasys.id's key for this purpose only,
// never the wallet-provider (WIA) keys. Payload exactly
// {iss, aud, iat, exp, jti, revoke: [{uri, idx}]}.
const (
	RevokeTyp      = "privasys-revoke+jwt"
	RevokeIss      = "https://privasys.id"
	RevokeMaxAge   = 5 * time.Minute
	RevokeMaxItems = 64
	// RevokePerMinute caps indices revoked per minute. Revocation cannot be
	// undone, so a stolen key must not empty the lists faster than an alert
	// can be acted on; a device removal revokes a handful (Security).
	RevokePerMinute = 120
	revokeBodyMax   = 32 << 10
	revokeSkew      = time.Minute
)

type revokeState struct {
	mu     sync.Mutex
	jtis   map[string]time.Time // jti -> forget after
	window []time.Time          // one entry per index revoked, last minute
	total  uint64
}

// counts reports the indices revoked in the last minute and in all since
// start, for GET /status (Monitoring pages on a spike).
func (r *revokeState) counts(now time.Time) (int, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(now)
	return len(r.window), r.total
}

func (r *revokeState) prune(now time.Time) {
	cut := 0
	for cut < len(r.window) && now.Sub(r.window[cut]) >= time.Minute {
		cut++
	}
	r.window = r.window[cut:]
	for j, until := range r.jtis {
		if now.After(until) {
			delete(r.jtis, j)
		}
	}
}

type revokeItem struct {
	URI string `json:"uri"`
	Idx *int   `json:"idx"`
}

type revokeClaims struct {
	Iss    string       `json:"iss"`
	Aud    string       `json:"aud"`
	Iat    json.Number  `json:"iat"`
	Exp    json.Number  `json:"exp"`
	Jti    string       `json:"jti"`
	Revoke []revokeItem `json:"revoke"`
}

// RevocationKeys returns the configured privasys.id revocation keys.
func (s *Server) RevocationKeys() []jose.JWK {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cfg == nil || s.cfg.RevocationJWKS == nil {
		return nil
	}
	return append([]jose.JWK(nil), s.cfg.RevocationJWKS.Keys...)
}

// verifyRevoke checks a revocation request and returns its claims and kid.
func verifyRevoke(token string, keys []jose.JWK, aud string, now time.Time) (*revokeClaims, string, error) {
	if len(keys) == 0 {
		return nil, "", errors.New("no revocation keys are configured")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", errors.New("not a compact JWS")
	}
	hb, err := jose.UnB64(parts[0])
	if err != nil {
		return nil, "", errors.New("header is not base64url")
	}
	if err := jose.StrictJSON(hb); err != nil {
		return nil, "", err
	}
	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, "", errors.New("header is not JSON")
	}
	for k := range hdr {
		if k != "alg" && k != "typ" && k != "kid" {
			return nil, "", fmt.Errorf("header member %q is not allowed", k)
		}
	}
	p, err := jose.Parse(token)
	if err != nil {
		return nil, "", err
	}
	if p.Header.Alg != jose.AlgES256 {
		return nil, "", errors.New("alg must be ES256")
	}
	if p.Header.Typ != RevokeTyp {
		return nil, "", errors.New("not a revocation request")
	}
	var key *jose.JWK
	for _, k := range keys {
		if p.Header.Kid != "" && k.Kid == p.Header.Kid {
			k := k
			key = &k
			break
		}
	}
	if key == nil {
		return nil, "", errors.New("not signed by a privasys.id revocation key")
	}
	pub, err := key.Public()
	if err != nil {
		return nil, "", err
	}
	if err := p.Verify(pub); err != nil {
		return nil, "", err
	}
	if err := jose.StrictJSON(p.Payload); err != nil {
		return nil, "", err
	}
	var c revokeClaims
	dec := json.NewDecoder(bytes.NewReader(p.Payload))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, "", errors.New("the request carries other claims or does not parse")
	}
	if c.Iss != RevokeIss {
		return nil, "", errors.New("iss is not privasys.id")
	}
	if c.Aud == "" || c.Aud != aud {
		return nil, "", errors.New("aud is not this verifier")
	}
	if c.Jti == "" || len(c.Jti) > 128 {
		return nil, "", errors.New("jti missing or too long")
	}
	iat, err1 := c.Iat.Int64()
	exp, err2 := c.Exp.Int64()
	if err1 != nil || err2 != nil {
		return nil, "", errors.New("iat and exp must be integers")
	}
	at, until := time.Unix(iat, 0), time.Unix(exp, 0)
	if at.After(now.Add(revokeSkew)) || now.Sub(at) > RevokeMaxAge+revokeSkew {
		return nil, "", errors.New("the request is too old or from the future")
	}
	if !until.After(at) || until.Sub(at) > RevokeMaxAge || !until.After(now.Add(-revokeSkew)) {
		return nil, "", errors.New("exp must be after iat, at most 5 minutes later, and not past")
	}
	if len(c.Revoke) == 0 || len(c.Revoke) > RevokeMaxItems {
		return nil, "", fmt.Errorf("revoke must list 1 to %d indices", RevokeMaxItems)
	}
	seen := map[revokeKey]bool{}
	for _, it := range c.Revoke {
		if it.URI == "" || it.Idx == nil || *it.Idx < 0 {
			return nil, "", errors.New("every entry needs a uri and a non-negative idx")
		}
		k := revokeKey{it.URI, *it.Idx}
		if seen[k] {
			return nil, "", errors.New("an index is listed twice")
		}
		seen[k] = true
	}
	return &c, key.Kid, nil
}

type revokeKey struct {
	uri string
	idx int
}

func (s *Server) statusRevoke(w http.ResponseWriter, r *http.Request, is *Issuance) {
	w.Header().Set("Cache-Control", "no-store")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, revokeBodyMax))
	if err != nil {
		writeError(w, 400, "request body too large or unreadable")
		return
	}
	now := s.o.Now()
	c, kid, err := verifyRevoke(strings.TrimSpace(string(raw)), s.RevocationKeys(), is.Issuer.Iss, now)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	// All or nothing: every list must be ours and every index allocated
	// before any is revoked.
	for _, it := range c.Revoke {
		if !is.Status.Allocated(it.URI, *it.Idx) {
			writeError(w, 400, "an index is not allocated on this verifier's lists")
			return
		}
	}

	rs := &s.revocations
	rs.mu.Lock()
	rs.prune(now)
	if _, used := rs.jtis[c.Jti]; used {
		rs.mu.Unlock()
		writeError(w, 400, "jti already used")
		return
	}
	if len(rs.window)+len(c.Revoke) > RevokePerMinute {
		rs.mu.Unlock()
		log.Printf("revoke: refused, over %d indices a minute (kid %s, %d asked)", RevokePerMinute, kid, len(c.Revoke))
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many revocations; retry later")
		return
	}
	if rs.jtis == nil {
		rs.jtis = map[string]time.Time{}
	}
	// The jti is held for the request's whole validity, so it cannot be
	// replayed while it would still be accepted.
	rs.jtis[c.Jti] = now.Add(RevokeMaxAge + 2*revokeSkew)
	for range c.Revoke {
		rs.window = append(rs.window, now)
	}
	rs.mu.Unlock()

	for _, it := range c.Revoke {
		if err := is.Status.Revoke(*it.Idx, it.URI); err != nil {
			// Not acknowledged: privasys.id retries with a new request.
			// Indices already anchored stay revoked (idempotent).
			rs.mu.Lock()
			delete(rs.jtis, c.Jti)
			rs.mu.Unlock()
			log.Printf("revoke: jti %s kid %s: %v", c.Jti, kid, err)
			writeError(w, http.StatusServiceUnavailable, "revocation not recorded; retry")
			return
		}
	}
	rs.mu.Lock()
	rs.total += uint64(len(c.Revoke))
	rs.mu.Unlock()

	uris := map[string]bool{}
	for _, it := range c.Revoke {
		uris[it.URI] = true
	}
	list := make([]string, 0, len(uris))
	for u := range uris {
		list = append(list, u)
	}
	sort.Strings(list)
	// Enough to trace a bad batch and re-issue its holders; no index list.
	log.Printf("revoke: accepted jti %s kid %s count %d lists %s", c.Jti, kid, len(c.Revoke), strings.Join(list, ","))
	writeJSON(w, 200, map[string]any{"revoked": len(c.Revoke)})
}
