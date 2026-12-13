// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keyattest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
)

// TypIOS is privasys.id's statement over an iOS App Attest assertion.
const TypIOS = "privasys-key-attestation+jwt"

// IOSMaxAge is how old a statement may be: the wallet asks privasys.id for
// it just before sending the credential request.
const IOSMaxAge = 5 * time.Minute

// IOS checks privasys.id's statements. Keys returns privasys.id's
// statement keys at the time of the call.
type IOS struct {
	Keys func() []jose.JWK
	Now  func() time.Time
	Skew time.Duration
}

// Check verifies a statement for key and c_nonce. The statement says
// privasys.id checked an App Attest assertion, made by our genuine app on
// a genuine device, whose clientDataHash is SHA-256(key_hash || c_nonce);
// key_hash is the holder key's RFC 7638 thumbprint, base64url.
func (s *IOS) Check(key oid4vci.HolderKey, nonce, token string) error {
	if s.Keys == nil {
		return errors.New("ios: the checker is not configured")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("ios: not a compact JWS")
	}
	hb, err := jose.UnB64(parts[0])
	if err != nil {
		return errors.New("ios: header is not base64url")
	}
	if err := jose.StrictJSON(hb); err != nil {
		return fmt.Errorf("ios: %w", err)
	}
	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return errors.New("ios: header is not JSON")
	}
	for k := range hdr {
		if k != "alg" && k != "typ" && k != "kid" {
			return fmt.Errorf("ios: header member %q is not allowed", k)
		}
	}
	p, err := jose.Parse(token)
	if err != nil {
		return fmt.Errorf("ios: %w", err)
	}
	if p.Header.Typ != TypIOS {
		return errors.New("ios: not a key attestation statement")
	}
	if p.Header.Kid == "" {
		return errors.New("ios: no kid")
	}
	var k *jose.JWK
	for _, c := range s.Keys() {
		if c.Kid == p.Header.Kid {
			c := c
			k = &c
			break
		}
	}
	if k == nil {
		return errors.New("ios: not signed by a privasys.id statement key")
	}
	pub, err := k.Public()
	if err != nil {
		return err
	}
	if err := p.Verify(pub); err != nil {
		return fmt.Errorf("ios: %w", err)
	}
	if err := jose.StrictJSON(p.Payload); err != nil {
		return fmt.Errorf("ios: %w", err)
	}
	var c struct {
		KeyHash  string      `json:"key_hash"`
		CNonce   string      `json:"c_nonce"`
		Platform string      `json:"platform"`
		Iat      json.Number `json:"iat"`
	}
	dec := json.NewDecoder(bytes.NewReader(p.Payload))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return errors.New("ios: the statement carries other claims or does not parse")
	}
	if c.Platform != "ios" {
		return errors.New("ios: the statement is not for iOS")
	}
	tp, err := key.JWK.Thumbprint()
	if err != nil {
		return err
	}
	if !holder.Equal(c.KeyHash, tp) {
		return errors.New("ios: the statement is for another key")
	}
	if !holder.Equal(c.CNonce, nonce) {
		return errors.New("ios: the statement is for another c_nonce")
	}
	iat, err := c.Iat.Int64()
	if err != nil {
		return errors.New("ios: iat is not an integer")
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	at := time.Unix(iat, 0)
	if at.After(now.Add(s.Skew)) || now.Sub(at) > IOSMaxAge {
		return errors.New("ios: the statement is too old or from the future")
	}
	return nil
}
