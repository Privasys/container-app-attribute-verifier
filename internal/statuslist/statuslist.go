// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package statuslist publishes and reads IETF OAuth Token Status Lists
// (draft-ietf-oauth-status-list-21) in JWT form, one bit per credential:
// 0 valid, 1 invalid (revoked).
//
// Sizing (Security, F5 section 7): every list holds exactly Size entries,
// indices are drawn uniformly at random from the unused ones and never
// reused, and a list takes no new index once half are used, so a list
// always offers a large crowd.
//
// The token is signed ES256 only: a stated exception to the dual-signature
// rule, by artefact type (typ statuslist+jwt) only, because a list is
// replaced every hour and the years-later re-check never depends on it. It
// moves to ML-DSA-65 when ES256 is in doubt.
package statuslist

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

const (
	// Size is the number of entries in every list (2^17).
	Size = 1 << 17
	// Typ is the token's JOSE typ.
	Typ = "statuslist+jwt"
	// MediaType is what the list is served as.
	MediaType = "application/statuslist+jwt"
	// TTL is how long a relying party may cache the list.
	TTL = time.Hour
	// Validity is each token's lifetime (exp - iat). An older, unexpired list
	// can be replayed by the host or a CDN, so a revocation takes effect only
	// once every older list has expired: the documented revocation delay is
	// up to Validity, not TTL.
	Validity = 2 * time.Hour
)

// ErrFull is Allocate's error once half the list is used.
var ErrFull = errors.New("statuslist: the list takes no new index")

// List is one status list: the revocation bits and which indices are used.
type List struct {
	mu      sync.Mutex
	uri     string
	revoked []byte
	used    []byte
	nUsed   int
}

// New makes an empty list served at uri (https).
func New(uri string) (*List, error) {
	if !strings.HasPrefix(uri, "https://") {
		return nil, errors.New("statuslist: the uri must be https")
	}
	return &List{uri: uri, revoked: make([]byte, Size/8), used: make([]byte, Size/8)}, nil
}

// URI is where the list is served; it is the token's sub.
func (l *List) URI() string { return l.uri }

func bit(b []byte, i int) bool { return b[i/8]&(1<<(i%8)) != 0 }
func set(b []byte, i int)      { b[i/8] |= 1 << (i % 8) }

// Allocate draws an unused index uniformly at random and marks it used.
func (l *List) Allocate() (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.nUsed >= Size/2 {
		return 0, ErrFull
	}
	var buf [4]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		i := int(binary.BigEndian.Uint32(buf[:]) % Size) // Size divides 2^32: uniform
		if !bit(l.used, i) {
			set(l.used, i)
			l.nUsed++
			return i, nil
		}
	}
}

// Revoke marks an allocated index invalid. It cannot be undone.
func (l *List) Revoke(i int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i < 0 || i >= Size || !bit(l.used, i) {
		return errors.New("statuslist: revoke of an index never allocated")
	}
	set(l.revoked, i)
	return nil
}

// Encode is the list's lst: the bits (index i at bit i%8 of byte i/8, least
// significant first), ZLIB-compressed at the best level, base64url.
func Encode(bits []byte) (string, error) {
	var buf bytes.Buffer
	w, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(bits); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return jose.B64(buf.Bytes()), nil
}

// Decode reverses Encode, refusing more than max bytes once inflated.
func Decode(lst string, max int) ([]byte, error) {
	raw, err := jose.UnB64(lst)
	if err != nil {
		return nil, errors.New("statuslist: lst is not base64url")
	}
	r, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("statuslist: lst is not ZLIB")
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		return nil, errors.New("statuslist: lst does not inflate")
	}
	if len(out) > max {
		return nil, errors.New("statuslist: lst inflates too large")
	}
	return out, nil
}

// Payload is the status list token's claims.
type Payload struct {
	Sub string `json:"sub"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	TTL int64  `json:"ttl"`
	// Dev marks a list a dev verifier signed; readers refuse it unless
	// configured for dev (Security, 2026-12-13).
	Dev        bool `json:"dev,omitempty"`
	StatusList struct {
		Bits int    `json:"bits"`
		Lst  string `json:"lst"`
	} `json:"status_list"`
}

// Token signs the current list as a compact JWT valid for Validity.
func (l *List) Token(s jose.RawSigner, now time.Time) (string, error) { return l.token(s, now, false) }

func (l *List) token(s jose.RawSigner, now time.Time, dev bool) (string, error) {
	l.mu.Lock()
	bits := append([]byte(nil), l.revoked...)
	l.mu.Unlock()
	lst, err := Encode(bits)
	if err != nil {
		return "", err
	}
	p := Payload{Sub: l.uri, Iat: now.Unix(), Exp: now.Add(Validity).Unix(), TTL: int64(TTL / time.Second)}
	p.Dev = dev
	p.StatusList.Bits = 1
	p.StatusList.Lst = lst
	return jose.SignCompact(s, Typ, p)
}

// Check reads a status list token for a credential that names (uri, idx):
// signed by pub with typ statuslist+jwt, sub equal to uri, iat not in the
// future and exp not past (within skew), one bit per entry, idx in range.
// It reports whether the credential is valid.
func Check(token string, pub crypto.PublicKey, uri string, idx int64, now time.Time, skew time.Duration) (bool, error) {
	var p Payload
	parsed, err := jose.Parse(token)
	if err != nil {
		return false, err
	}
	if err := jose.StrictJSON(parsed.Payload); err != nil {
		return false, err
	}
	if _, err := jose.VerifyWith(token, pub, Typ, &p); err != nil {
		return false, err
	}
	if p.Sub == "" || p.Sub != uri {
		return false, errors.New("statuslist: the list is not the one the credential names")
	}
	if p.Iat == 0 || time.Unix(p.Iat, 0).After(now.Add(skew)) {
		return false, errors.New("statuslist: iat missing or in the future")
	}
	if p.Exp == 0 || !time.Unix(p.Exp, 0).After(now.Add(-skew)) {
		return false, errors.New("statuslist: the list has expired")
	}
	if p.StatusList.Bits != 1 {
		return false, fmt.Errorf("statuslist: bits %d, want 1", p.StatusList.Bits)
	}
	bits, err := Decode(p.StatusList.Lst, Size/8)
	if err != nil {
		return false, err
	}
	if idx < 0 || idx >= int64(len(bits))*8 {
		return false, errors.New("statuslist: the index is outside the list")
	}
	return !bit(bits, int(idx)), nil
}

// MarshalState and UnmarshalState persist a list (uri, used and revoked
// bits). Where the state lives, and how it is protected against a host
// that could un-revoke, is decided with the store (F5 section 7).
func (l *List) MarshalState() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return json.Marshal(struct {
		URI     string `json:"uri"`
		Used    string `json:"used"`
		Revoked string `json:"revoked"`
	}{l.uri, jose.B64(l.used), jose.B64(l.revoked)})
}

// UnmarshalState restores a list saved with MarshalState.
func UnmarshalState(raw []byte) (*List, error) {
	var s struct {
		URI     string `json:"uri"`
		Used    string `json:"used"`
		Revoked string `json:"revoked"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	l, err := New(s.URI)
	if err != nil {
		return nil, err
	}
	used, err1 := jose.UnB64(s.Used)
	rev, err2 := jose.UnB64(s.Revoked)
	if err1 != nil || err2 != nil || len(used) != Size/8 || len(rev) != Size/8 {
		return nil, errors.New("statuslist: malformed state")
	}
	l.used, l.revoked = used, rev
	for i := 0; i < Size; i++ {
		if bit(rev, i) && !bit(used, i) {
			return nil, errors.New("statuslist: a revoked index was never allocated")
		}
		if bit(used, i) {
			l.nUsed++
		}
	}
	return l, nil
}
