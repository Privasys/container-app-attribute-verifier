// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/lifetime"
	"github.com/Privasys/container-app-attribute-verifier/internal/proof"
	"github.com/Privasys/container-app-attribute-verifier/internal/sources"
)

// issueSource answers /attest after the cut-off: one dual-signed source
// proof for everything the check established (or, for a rebind, for what
// the old proof stated, bound to the new device and never outliving it),
// returned once per attribute as before, with proof now the JSON object.
func (s *Server) issueSource(w http.ResponseWriter, r *http.Request, res *sources.Result, rebound *proof.VerifiedSource,
	bind proof.Binding, cardID string, now time.Time) {
	if s.issuer(r) == "" {
		writeError(w, http.StatusServiceUnavailable, "the verifier's issuer is not configured yet")
		return
	}
	sp := proof.SourceProof{JTI: proof.NewJTI(), Iss: s.issuer(r), Holder: bind, Now: now,
		Attributes: map[string]proof.SourceAttribute{}}
	if rebound != nil {
		sp.Source, sp.Evidence, sp.MaterialAt = rebound.Source, rebound.Evidence, rebound.MaterialAt
		sp.ReboundFrom, sp.NotAfter = rebound.JTI, rebound.Exp
		// A document's expiry travels in the evidence; an identity-document
		// proof rebinds only with its receipt jti, which keys its daily cap.
		sp.DocExpiry = sources.EvidenceDocExpiry(rebound.Evidence)
		if rebound.Source == sources.IVRSource && sources.EvidenceIVRJTI(rebound.Evidence) == "" {
			writeError(w, 422, "an identity-document proof rebinds only with its evidence disclosed")
			return
		}
		for n, a := range rebound.Attributes {
			sp.Attributes[n] = a
		}
	} else {
		sp.Source, sp.Evidence, sp.MaterialAt = res.Source, res.Evidence, res.MaterialAt
		sp.DocExpiry, sp.NotAfter = res.DocExpiry, res.NotAfter
		for _, v := range res.Values {
			method := res.Method
			if v.Method != "" {
				method = v.Method
			}
			sp.Attributes[v.Attr] = proof.SourceAttribute{Value: v.Value, Method: method, Label: res.Label}
		}
	}
	names := make([]string, 0, len(sp.Attributes))
	for n := range sp.Attributes {
		names = append(names, n)
	}
	sort.Strings(names)
	life, err := lifetime.Check(names, sp.DocExpiry)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	sp.Lifetime = life
	g, err := proof.IssueSource(sp, s.o.Pair.Signers())
	if errors.Is(err, proof.ErrAlreadyExpired) {
		writeError(w, 422, err.Error())
		return
	}
	if err != nil {
		writeError(w, 500, "could not sign the proof")
		return
	}
	if cardID != "" {
		// The back office keeps the hash of every statement made about a
		// check: here SHA-256 of the issuer-signed part (the first signature's
		// compact form).
		d := sha256.Sum256([]byte(g.Signatures[0].Protected + "." + g.Payload + "." + g.Signatures[0].Signature))
		if err := s.cards.Statement(r.Context(), cardID, jose.B64(d[:])); err != nil {
			writeError(w, 502, "the back office could not record the statement")
			return
		}
	}
	raw, err := json.Marshal(g)
	if err != nil {
		writeError(w, 500, "could not encode the proof")
		return
	}
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		a := sp.Attributes[n]
		out = append(out, map[string]any{"attr": n, "value": a.Value, "method": a.Method,
			"source": sp.Source, "label": a.Label, "proof": json.RawMessage(raw)})
	}
	writeJSON(w, 200, map[string]any{"proofs": out})
}
