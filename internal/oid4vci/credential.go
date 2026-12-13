// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/sdjwt"
)

// TypCredential is the credential's JOSE typ (SD-JWT VC).
const TypCredential = "dc+sd-jwt"

// Attribute is one attribute a source check established.
type Attribute struct {
	Value  any    `json:"value"`
	Method string `json:"method"`
	Source string `json:"source"`
}

// Spec is everything one credential states.
type Spec struct {
	Iss        string
	Vct        string
	Holder     HolderKey
	Attributes map[string]Attribute
	// Lifetime is the shortest lifetime of the attributes carried (F5
	// decision 8).
	Lifetime time.Duration
	// DocExpiry, if set, is an ID document's own expiry, which caps exp.
	DocExpiry time.Time
	// NotAfter, if set, is the source proof's own exp: a credential never
	// outlives the check it came from, so an email checked once stays valid
	// 3 years from the check, not 3 years from the last pool refill.
	NotAfter  time.Time
	StatusIdx int
	StatusURI string
	Now       time.Time
}

// MinLifetime is the shortest attribute lifetime month rounding allows: any
// shorter one could round into the past (use week rounding for it instead).
const MinLifetime = 62 * 24 * time.Hour

// ErrDocExpiresThisMonth refuses a credential whose document expires within
// the current month: exp, rounded to the month start, would already be past.
// The holder renews the document.
var ErrDocExpiresThisMonth = errors.New("oid4vci: the document expires this month; renew it to get a credential")

// ErrSourceExpired refuses a credential whose source proof ends this month:
// the holder checks the source again. VerifySource already refuses an
// expired source proof, and a source exp is a month start, so this is a
// second line only.
var ErrSourceExpired = errors.New("oid4vci: the source check this credential would come from has expired; check it again")

// month floors t to the first day of its month, UTC: a document's expiry
// is close to unique, so exp reveals only its month.
func month(t time.Time) int64 {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC).Unix()
}

// day floors t to midnight UTC, so every credential issued that day carries
// the same iat, and an expiry cannot tell copies apart.
func day(t time.Time) int64 {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).Unix()
}

// Build issues one credential (F5 section 3): every attribute selectively
// disclosable with a fresh salt, the holder key in cnf, iat rounded to the
// day, exp = min(iat + lifetime, document expiry) rounded down to the first
// of its month, the status list reference, and nothing else: no sub, no
// jti, no proof reference, no measurement, no exact time, no device or
// wallet identifier.
func Build(s Spec, signers []jose.RawSigner) (*jose.General, error) {
	if s.Iss == "" || s.Vct == "" || len(s.Attributes) == 0 || s.StatusURI == "" || s.StatusIdx < 0 {
		return nil, errors.New("oid4vci: incomplete credential")
	}
	iat := day(s.Now)
	if s.Lifetime < MinLifetime {
		return nil, errors.New("oid4vci: an attribute lifetime under two months would round into the past")
	}
	end := time.Unix(iat, 0).Add(s.Lifetime)
	byDoc := false
	if !s.DocExpiry.IsZero() && s.DocExpiry.Before(end) {
		end, byDoc = s.DocExpiry, true
	}
	bySource := false
	if !s.NotAfter.IsZero() && s.NotAfter.Before(end) {
		end, byDoc, bySource = s.NotAfter, false, true
	}
	exp := month(end)
	if byDoc && exp <= s.Now.Unix() {
		return nil, ErrDocExpiresThisMonth
	}
	if bySource && exp <= s.Now.Unix() {
		return nil, ErrSourceExpired
	}
	if exp <= s.Now.Unix() {
		return nil, errors.New("oid4vci: the credential would already be expired")
	}
	jwkRaw, err := json.Marshal(s.Holder.JWK)
	if err != nil {
		return nil, err
	}
	var jwk map[string]any
	if err := json.Unmarshal(jwkRaw, &jwk); err != nil {
		return nil, err
	}
	plain := map[string]any{
		"iss": s.Iss,
		"vct": s.Vct,
		"iat": iat,
		"exp": exp,
		"cnf": map[string]any{"jwk": jwk},
		"status": map[string]any{"status_list": map[string]any{
			"idx": s.StatusIdx, "uri": s.StatusURI,
		}},
	}
	selective := map[string]any{}
	for name, a := range s.Attributes {
		if a.Method == "" || a.Source == "" {
			return nil, errors.New("oid4vci: an attribute without method or source")
		}
		selective[name] = map[string]any{"value": a.Value, "method": a.Method, "source": a.Source}
	}
	return sdjwt.Issue(TypCredential, plain, selective, signers)
}
