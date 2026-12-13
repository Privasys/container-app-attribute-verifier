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
	// Exp is the end of the proof's life: the shortest lifetime of its
	// attributes, capped by a document's expiry.
	Exp time.Time
	Iat time.Time
	// ReboundFrom names the proof this one replaced on a new device.
	ReboundFrom string
}

// IssueSource signs a source-check proof with every signer.
func IssueSource(p SourceProof, signers []jose.RawSigner) (*jose.General, error) {
	if p.JTI == "" || p.Iss == "" || p.Source == "" || len(p.Attributes) == 0 || p.Holder.Commitment == "" || p.Holder.Device == "" {
		return nil, errors.New("proof: incomplete source proof")
	}
	if !p.Exp.After(p.Iat) {
		return nil, errors.New("proof: the proof would already be expired")
	}
	ev := map[string]any{}
	for k, v := range p.Evidence {
		ev[k] = v
	}
	if p.ReboundFrom != "" {
		ev["rebound_from"] = p.ReboundFrom
	}
	plain := map[string]any{
		"jti": p.JTI, "iss": p.Iss, "vct": SourceVCT,
		"iat": p.Iat.Unix(), "exp": p.Exp.Unix(),
		"source": p.Source, "material_at": p.MaterialAt.Unix(),
		"evidence": ev,
		"holder":   map[string]any{"commitment": p.Holder.Commitment, "device": p.Holder.Device},
	}
	selective := map[string]any{}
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
}

// VerifySource checks a source proof under the verifier's pinned pair (both
// signatures required), its validity claims, and returns what it states.
func VerifySource(raw []byte, pair []jose.PinnedKey, iss string, now time.Time) (*VerifiedSource, error) {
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
	if out.JTI == "" || out.Source == "" || out.Holder.Commitment == "" || out.Holder.Device == "" {
		return nil, errors.New("proof: the source proof lacks jti, source or holder")
	}
	if e, ok := c.Claims["exp"].(json.Number); ok {
		if n, err := e.Int64(); err == nil {
			out.Exp = time.Unix(n, 0)
		}
	}
	for _, name := range c.Disclosed {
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
