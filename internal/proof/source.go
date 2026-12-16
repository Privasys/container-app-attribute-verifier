// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package proof

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/sdjwt"
)

// Source-check proofs (F5 section 6): one SD-JWT per source check (one
// provider sign-in, one card check, one mail code), carrying every attribute
// that check established as a selective disclosure, signed with both of the
// verifier's keys. The wallet keeps it, syncs it and backs it up; it is the
// authorisation for issuing credentials and can be shown, in part, to a
// third party.
const (
	SourceTyp = "dc+sd-jwt"
	SourceVCT = "https://vct.privasys.org/source-proof/v1"
)

// SourceAttribute is one attribute a source check established.
type SourceAttribute struct {
	Value  any            `json:"value"`
	Method string         `json:"method"`
	Label  map[string]any `json:"label,omitempty"`
}

// SourceProof is what a source-check proof states.
type SourceProof struct {
	JTI        string
	Iss        string
	Source     string
	Attributes map[string]SourceAttribute
	MaterialAt time.Time
	Evidence   map[string]any
	Holder     Binding
	// Lifetime is the shortest lifetime of its attributes; DocExpiry, if set,
	// caps it. exp = min(iat + Lifetime, DocExpiry) rounded down to the
	// first of its month, as for credentials.
	Lifetime  time.Duration
	DocExpiry time.Time
	Now       time.Time
	// ReboundFrom names the proof this one replaced on a new device.
	ReboundFrom string
	// NotAfter, if set, caps exp: a rebound proof keeps the expiry of the
	// proof it replaces, so moving to a new phone never extends a check.
	NotAfter time.Time
}

// ErrAlreadyExpired refuses a proof whose exp, rounded down to the first of
// its month, is already past: a document expiring this month, or material
// whose own exp falls this month.
var ErrAlreadyExpired = errors.New("proof: the proof would already be expired (a document expiring this month must be renewed)")

// IssueSource signs a source-check proof with every signer.
func IssueSource(p SourceProof, signers []jose.RawSigner) (*jose.General, error) {
	if p.JTI == "" || p.Iss == "" || p.Source == "" || len(p.Attributes) == 0 || p.Holder.Commitment == "" || p.Holder.Device == "" {
		return nil, errors.New("proof: incomplete source proof")
	}
	iat := dayFloor(p.Now)
	end := time.Unix(iat, 0).Add(p.Lifetime)
	if !p.DocExpiry.IsZero() && p.DocExpiry.Before(end) {
		end = p.DocExpiry
	}
	if !p.NotAfter.IsZero() && p.NotAfter.Before(end) {
		end = p.NotAfter
	}
	exp := monthFloor(end)
	if p.Lifetime <= 0 || exp <= p.Now.Unix() {
		return nil, ErrAlreadyExpired
	}
	ev := map[string]any{}
	for k, v := range p.Evidence {
		ev[k] = v
	}
	if p.ReboundFrom != "" {
		ev["rebound_from"] = p.ReboundFrom
	}
	// Plain claims are seen by every third party shown the proof, so they
	// are only what names the type and its validity. Everything that is
	// unique to the holder or the phone is a disclosure the wallet gives the
	// verifier at issuance and rebind, and withholds from third parties.
	plain := map[string]any{
		"iss": p.Iss, "vct": SourceVCT, "iat": iat, "exp": exp, "source": p.Source,
	}
	selective := map[string]any{
		"jti":         p.JTI,
		"holder":      map[string]any{"commitment": p.Holder.Commitment, "device": p.Holder.Device},
		"evidence":    ev,
		"material_at": p.MaterialAt.Unix(),
	}
	for _, n := range ownClaims {
		if _, clash := p.Attributes[n]; clash {
			return nil, fmt.Errorf("proof: attribute name %q is reserved", n)
		}
	}
	for name, a := range p.Attributes {
		if a.Method != Proven && a.Method != Observed {
			return nil, fmt.Errorf("proof: method %q", a.Method)
		}
		v := map[string]any{"value": a.Value, "method": a.Method}
		if len(a.Label) > 0 {
			v["label"] = a.Label
		}
		selective[name] = v
	}
	return sdjwt.Issue(SourceTyp, plain, selective, signers)
}

// VerifiedSource is a source proof that verified, with every disclosure the
// holder presented.
type VerifiedSource struct {
	JTI        string
	Source     string
	Holder     Binding
	Attributes map[string]SourceAttribute
	Exp        time.Time
	// Evidence and MaterialAt, when disclosed (own use), let a rebind carry
	// them to the new proof.
	Evidence   map[string]any
	MaterialAt time.Time
}

// VerifySource checks a source proof under the verifier's pinned pair (both
// signatures required), its validity claims, and returns what it states.
// ownUse is the verifier's own check (issuance, rebind): jti and holder must
// then be disclosed. A third party's check (ownUse false) needs neither.
func VerifySource(raw []byte, pair []jose.PinnedKey, iss string, now time.Time, ownUse bool) (*VerifiedSource, error) {
	kids := make([]string, 0, len(pair))
	for _, k := range pair {
		kids = append(kids, k.Kid)
	}
	c, err := sdjwt.Verify(raw, jose.GeneralPolicy{Typ: SourceTyp, Pair: pair, Verify: kids},
		sdjwt.Expect{Iss: iss, Vct: SourceVCT, Now: now, Skew: 5 * time.Minute})
	if err != nil {
		return nil, err
	}
	out := &VerifiedSource{Attributes: map[string]SourceAttribute{}}
	out.JTI, _ = c.Claims["jti"].(string)
	out.Source, _ = c.Claims["source"].(string)
	h, _ := c.Claims["holder"].(map[string]any)
	out.Holder.Commitment, _ = h["commitment"].(string)
	out.Holder.Device, _ = h["device"].(string)
	out.Evidence, _ = c.Claims["evidence"].(map[string]any)
	if m, ok := c.Claims["material_at"].(json.Number); ok {
		if n, err := m.Int64(); err == nil {
			out.MaterialAt = time.Unix(n, 0)
		}
	}
	if out.Source == "" {
		return nil, errors.New("proof: the source proof names no source")
	}
	if ownUse && (out.JTI == "" || out.Holder.Commitment == "" || out.Holder.Device == "") {
		return nil, errors.New("proof: the source proof must disclose its jti and holder to the verifier")
	}
	if e, ok := c.Claims["exp"].(json.Number); ok {
		if n, err := e.Int64(); err == nil {
			out.Exp = time.Unix(n, 0)
		}
	}
	for _, name := range c.Disclosed {
		if isOwnClaim(name) {
			continue
		}
		raw, err := json.Marshal(c.Claims[name])
		if err != nil {
			return nil, err
		}
		var a SourceAttribute
		if err := json.Unmarshal(raw, &a); err != nil || (a.Method != Proven && a.Method != Observed) {
			return nil, fmt.Errorf("proof: attribute %q is malformed", name)
		}
		out.Attributes[name] = a
	}
	return out, nil
}

// ownClaims are the disclosures that carry the proof's own data, not an
// attribute: unique to the holder or the phone, withheld from third parties.
var ownClaims = []string{"jti", "holder", "evidence", "material_at"}

func isOwnClaim(n string) bool {
	for _, o := range ownClaims {
		if n == o {
			return true
		}
	}
	return false
}

func dayFloor(t time.Time) int64 {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).Unix()
}

func monthFloor(t time.Time) int64 {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC).Unix()
}
