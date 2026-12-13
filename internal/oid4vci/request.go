// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// ConfigurationID is the one credential configuration the verifier offers.
const ConfigurationID = "verified-attributes"

// Device is the phone's main device key and its signature over the
// request's DeviceStatement, as in /attest: base64url SEC1 and raw r||s.
type Device struct {
	Pub string `json:"pub"`
	Sig string `json:"sig"`
}

// Request is the body of POST /oid4vci/credential (F5 section 3).
type Request struct {
	ConfigurationID string `json:"credential_configuration_id"`
	Proofs          struct {
		JWT []string `json:"jwt"`
	} `json:"proofs"`
	// KeyAttestations holds one entry per proof, in the same order: on
	// Android a JSON array of base64 DER certificates, leaf first; on iOS
	// the privasys-key-attestation+jwt string.
	KeyAttestations []json.RawMessage `json:"key_attestations"`
	SourceProof     json.RawMessage   `json:"source_proof"`
	Device          *Device           `json:"device"`
	WIA             string            `json:"wia"`
}

// Validate checks the request's shape before any signature work.
func (r *Request) Validate() error {
	if r.ConfigurationID != ConfigurationID {
		return fmt.Errorf("unsupported_credential_configuration: %q", r.ConfigurationID)
	}
	n := len(r.Proofs.JWT)
	if n == 0 {
		return errors.New("invalid_proof: no proof")
	}
	if n > PoolSize {
		return ErrTooManyProofs
	}
	if len(r.KeyAttestations) != n {
		return errors.New("invalid_proof: one key attestation per proof, in the same order")
	}
	for i, a := range r.KeyAttestations {
		if err := attestationShape(a); err != nil {
			return fmt.Errorf("invalid_proof: key attestation %d: %w", i, err)
		}
	}
	if len(bytes.TrimSpace(r.SourceProof)) == 0 || bytes.TrimSpace(r.SourceProof)[0] != '{' {
		return errors.New("invalid_request: source_proof must be the general-serialization object")
	}
	if r.Device == nil || r.Device.Pub == "" || r.Device.Sig == "" {
		return errors.New("invalid_request: the device key and its signature are required")
	}
	return nil
}

// attestationShape accepts exactly the two agreed shapes: a JSON string
// (iOS) or a non-empty JSON array of strings (Android).
func attestationShape(raw json.RawMessage) error {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return errors.New("empty")
	}
	switch t[0] {
	case '"':
		var s string
		if err := json.Unmarshal(t, &s); err != nil || s == "" {
			return errors.New("not a string")
		}
	case '[':
		var certs []string
		if err := json.Unmarshal(t, &certs); err != nil || len(certs) == 0 {
			return errors.New("not an array of certificates")
		}
		for _, c := range certs {
			if c == "" {
				return errors.New("an empty certificate")
			}
		}
	default:
		return errors.New("neither a statement nor a certificate chain")
	}
	return nil
}

// DeviceStatement is what the main device key signs for a credential
// request: {"op":"credential","proofs":[b64url(SHA-256(proof JWT))...],
// "source":<source proof jti>}, keys in that order, no whitespace. It has
// no timestamp: the c_nonces in the proofs give freshness, so the wallet
// signs it in the same Face ID as the proofs and sends it later.
func DeviceStatement(proofJWTs []string, sourceJTI string) ([]byte, error) {
	if len(proofJWTs) == 0 || sourceJTI == "" {
		return nil, errors.New("oid4vci: a device statement needs proofs and a source")
	}
	hashes := make([]string, len(proofJWTs))
	for i, p := range proofJWTs {
		h := sha256.Sum256([]byte(p))
		hashes[i] = jose.B64(h[:])
	}
	return jose.Canonical(map[string]any{"op": "credential", "proofs": hashes, "source": sourceJTI})
}
