// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/lifetime"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
	"github.com/Privasys/container-app-attribute-verifier/internal/proof"
	"github.com/Privasys/container-app-attribute-verifier/internal/sources"
)

// Issuance wires the OpenID4VCI endpoints (F5 section 3). Until it is set
// (the derived keys are ready), both routes answer 503.
type Issuance struct {
	Issuer *oid4vci.Issuer
	// Pair is the verifier's pinned key pair, which signed the source proofs.
	Pair []jose.PinnedKey
	// Dev marks a dev verifier.
	Dev bool
}

// credentialBodyMax bounds a credential request: three ML-DSA-65 proofs
// (about 7 KB each), three Android chains, a source proof and a WIA.
const credentialBodyMax = 256 << 10

func (s *Server) issuance(h func(http.ResponseWriter, *http.Request, *Issuance)) http.HandlerFunc {
	return s.configuredOnly(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		is := s.o.Issuance
		s.mu.RUnlock()
		if is == nil || is.Issuer == nil || len(is.Pair) == 0 {
			oidError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "credential issuance is not ready")
			return
		}
		h(w, r, is)
	})
}

// oidNonce is POST /oid4vci/nonce: a stateless c_nonce, valid 24 hours.
func (s *Server) oidNonce(w http.ResponseWriter, r *http.Request, is *Issuance) {
	n, err := is.Issuer.Nonces.New()
	if err != nil {
		oidError(w, 500, "server_error", "could not issue a nonce")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"c_nonce": n})
}

// oidCredential is POST /oid4vci/credential.
func (s *Server) oidCredential(rw http.ResponseWriter, r *http.Request, is *Issuance) {
	// One line per request, no personal data: the outcome, how many
	// credentials and how long it took.
	w := &statusWriter{ResponseWriter: rw, code: 200}
	issuedN, start := 0, time.Now()
	defer func() {
		log.Printf("oid4vci: credential request: status %d, %d issued, %s", w.code, issuedN, time.Since(start).Round(time.Millisecond))
	}()
	w.Header().Set("Cache-Control", "no-store")
	var req oid4vci.Request
	if err := decode(w, r, credentialBodyMax, &req); err != nil {
		oidError(w, 400, "invalid_request", err.Error())
		return
	}
	// A pre-release source proof (a compact JWS string) is the one case
	// for 409 (F5 section 8), and only when its single ES256 signature
	// verifies under the retired key: anything else is an ordinary refusal.
	if t := bytes.TrimSpace(req.SourceProof); len(t) > 0 && t[0] == '"' {
		var tok string
		if err := json.Unmarshal(t, &tok); err != nil || s.o.Signer == nil {
			oidError(w, 400, "invalid_request", "source_proof must be the general-serialization object")
			return
		}
		if _, err := proof.Verify(s.o.Signer, tok); err != nil {
			oidError(w, 401, "invalid_request", "source proof: "+err.Error())
			return
		}
		oidError(w, http.StatusConflict, "reverify", "this source proof predates credentials; check the source again")
		return
	}
	if err := req.Validate(); err != nil {
		writeOIDErr(w, err)
		return
	}
	now := s.o.Now()
	src, err := proof.VerifySource(req.SourceProof, is.Pair, is.Issuer.Iss, now, true)
	if err != nil {
		oidError(w, 400, "invalid_request", "source proof: "+err.Error())
		return
	}
	msg, err := oid4vci.DeviceStatement(req.Proofs.JWT, src.JTI)
	if err != nil {
		oidError(w, 400, "invalid_request", err.Error())
		return
	}
	checked, err := holder.CheckDevice(&holder.Device{Pub: req.Device.Pub, Sig: req.Device.Sig}, msg)
	if err != nil {
		oidError(w, 401, "invalid_request", err.Error())
		return
	}
	// One-shot: only a statement whose device signature verifies is
	// claimed, so no one else can fill the set; it is kept only once
	// credentials are issued.
	stmt, fresh := s.statements.reserve(msg, now)
	if !fresh {
		oidError(w, 400, "invalid_request", "this credential request was already used; sign a new one")
		return
	}
	issued := false
	defer func() {
		if !issued {
			s.statements.release(stmt)
		}
	}()
	if !holder.Equal(checked.Device, src.Holder.Device) {
		oidError(w, 403, "credential_request_denied", "the source proof is bound to another device")
		return
	}
	if err := s.checkWIA(req.WIA, checked); err != nil {
		oidError(w, 401, "invalid_request", err.Error())
		return
	}
	if ok, wait := s.issueLimit.Allow(checked.Device); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		oidError(w, http.StatusTooManyRequests, "credential_request_denied", "too many requests; try again later")
		return
	}
	attrs := make(map[string]oid4vci.Attribute, len(src.Attributes))
	for name, a := range src.Attributes {
		attrs[name] = oid4vci.Attribute{Value: a.Value, Method: a.Method, Source: src.Source}
	}
	proofs := make([]oid4vci.ProofWithAttestation, len(req.Proofs.JWT))
	for i, p := range req.Proofs.JWT {
		proofs[i] = oid4vci.ProofWithAttestation{JWT: p, Attestation: req.KeyAttestations[i]}
	}
	// The daily cap counts per source check. For an ID document the check
	// is the identity verifier's receipt, not this proof: one receipt can
	// be brought to /attest many times, each time for a new source proof,
	// so its credentials are counted under the receipt's jti, carried in
	// the evidence (signed by this verifier, and required here).
	capKey := src.JTI
	if src.Source == sources.IVRSource {
		jti := sources.EvidenceIVRJTI(src.Evidence)
		if jti == "" {
			oidError(w, 400, "invalid_request", "source proof: an identity-document proof must disclose its evidence")
			return
		}
		capKey = "ivr:" + jti
	}
	creds, err := is.Issuer.Issue(oid4vci.Source{JTI: capKey, Attributes: attrs, NotAfter: src.Exp,
		DocExpiry: sources.EvidenceDocExpiry(src.Evidence)}, proofs)
	if err != nil {
		writeOIDErr(w, err)
		return
	}
	out := make([]map[string]json.RawMessage, len(creds))
	for i, c := range creds {
		out[i] = map[string]json.RawMessage{"credential": c}
	}
	issued = true
	issuedN = len(creds)
	writeJSON(w, 200, map[string]any{"credentials": out})
}

// writeOIDErr maps an issuance error to its OpenID4VCI code. Anything not
// recognised is a server error, never a silent success.
func writeOIDErr(w http.ResponseWriter, err error) {
	msg := err.Error()
	switch {
	case errors.Is(err, oid4vci.ErrInvalidNonce):
		oidError(w, 400, "invalid_nonce", "the c_nonce has expired or is not ours; fetch a new one")
	case errors.Is(err, oid4vci.ErrCap):
		// The cap counts a rolling 24 hours; an hour is a fair retry.
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Hour.Seconds())))
		oidError(w, 403, "credential_request_denied", msg)
	case errors.Is(err, oid4vci.ErrDocExpiresThisMonth), errors.Is(err, oid4vci.ErrSourceExpired),
		errors.Is(err, lifetime.ErrNoDocExpiry), strings.HasPrefix(msg, "lifetime: "):
		oidError(w, 403, "credential_request_denied", msg)
	case errors.Is(err, oid4vci.ErrTooManyProofs), errors.Is(err, oid4vci.ErrSameKey),
		strings.HasPrefix(msg, "invalid_proof"):
		oidError(w, 400, "invalid_proof", msg)
	case strings.HasPrefix(msg, "unsupported_credential_configuration"):
		oidError(w, 400, "unsupported_credential_configuration", msg)
	case strings.HasPrefix(msg, "invalid_request"):
		oidError(w, 400, "invalid_request", msg)
	default:
		oidError(w, 500, "server_error", "could not issue the credentials")
	}
}

func oidError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]any{"error": code, "error_description": desc})
}

// WalletProviderKeys returns the configured wallet-provider keys, which also
// sign privasys.id's iOS key attestation statements.
func (s *Server) WalletProviderKeys() []jose.JWK {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cfg == nil || s.cfg.WalletProviderJWKS == nil {
		return nil
	}
	return append([]jose.JWK(nil), s.cfg.WalletProviderJWKS.Keys...)
}

// SetIssuance turns the OpenID4VCI and public F5 routes on. It is called
// once at start-up, before the server listens.
func (s *Server) SetIssuance(is *Issuance) {
	s.mu.Lock()
	s.o.Issuance = is
	s.mu.Unlock()
}

// maybeWire builds issuance the first time the issuer is known.
func (s *Server) maybeWire(issuer string) {
	if s.o.WireIssuance == nil || issuer == "" {
		return
	}
	s.mu.RLock()
	wired := s.o.Issuance != nil
	s.mu.RUnlock()
	if wired {
		return
	}
	is, err := s.o.WireIssuance(s, issuer)
	if err != nil {
		log.Printf("attribute-verifier: ALERT: issuance did not start: %v", err)
		return
	}
	s.SetIssuance(is)
	log.Printf("attribute-verifier: issuance on for %s", issuer)
}

// statusWriter remembers the status written, for the request log line.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}
