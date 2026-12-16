// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package sources

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/ivkey"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// An identity verifier's receipt (IVR) is source material: the identity
// verifier read an ID document's chip, checked its passive authentication
// and matched the holder's face, and signed a commitment to each field,
// SHA-256(utf8(value) || salt), bound to the device that read it. The
// wallet sends the IVR with the values and salts of the fields it wants
// proven; each one is checked against its commitment. The verifier keeps
// none of it, and logs none of it.

// IVRTyp is the JOSE typ of a receipt.
const IVRTyp = "application/privasys-ivr+jws"

// IVRSource is the source a receipt's attributes are proven by.
const IVRSource = "privasys_identity"

// IVRMaxPicture bounds the portrait sent as picture_id (base64url text).
const IVRMaxPicture = 100 << 10

// ivrPortraitPresence is the identity verifier's presence commitment to
// the portrait: opening it is its own ceremony, never a disclosure, so it
// is refused here whatever else the request says.
const ivrPortraitPresence = "picture_dg2"

// ivrAttrs maps a receipt field to the attribute it proves: the document
// form of the names, birth date and nationality (not the self-asserted
// ones), the rest under their own names.
var ivrAttrs = map[string]string{
	"given_name":      "given_name_id",
	"family_name":     "family_name_id",
	"birthdate":       "birthdate_id",
	"nationality":     "nationality_id",
	"picture_id":      "picture_id",
	"document_number": "document_number",
	"document_type":   "document_type",
	"sex":             "sex",
	"issuing_state":   "issuing_state",
	"doc_expiry":      "doc_expiry",
	"place_of_birth":  "place_of_birth",
	"personal_number": "personal_number",
}

// ErrIVRDocExpired refuses a receipt for a document past its expiry date.
var ErrIVRDocExpired = errors.New("ivr: the document has expired; verify a valid document")

// IVRKeys finds an identity verifier's attested receipt key.
type IVRKeys interface {
	Key(ctx context.Context, kid string) (*ivkey.Key, error)
}

// IVRField is one opened field: its value and the 16-byte salt, base64url.
type IVRField struct {
	Value string `json:"value"`
	Salt  string `json:"salt"`
}

// IVRMaterial is what the wallet sends for kind "ivr".
type IVRMaterial struct {
	IVR            string              `json:"ivr"`
	Fields         map[string]IVRField `json:"fields"`
	IncludePicture bool                `json:"include_picture"`
}

// ParseIVRMaterial reads the material strictly: no member twice anywhere
// (so no field is sent twice) and no member it does not know.
func ParseIVRMaterial(raw []byte) (IVRMaterial, error) {
	var m IVRMaterial
	if err := jose.StrictJSON(raw); err != nil {
		return m, errors.New("ivr: the material repeats a member or is not JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, errors.New("ivr: the material is not {ivr, fields, include_picture}")
	}
	return m, nil
}

type ivrClaims struct {
	V                json.Number       `json:"v"`
	JTI              string            `json:"jti"`
	Measurement      string            `json:"measurement"`
	HolderBinding    string            `json:"holder_binding"`
	HolderCommitment *string           `json:"holder_commitment"`
	Commitments      map[string]string `json:"commitments"`
	Iat              json.Number       `json:"iat"`
	Exp              json.Number       `json:"exp"`
	Doc              struct {
		PassiveAuth *bool  `json:"passive_auth"`
		ChipAuth    *bool  `json:"chip_auth"`
		DocExpiry   string `json:"doc_expiry"`
	} `json:"doc"`
	Biometric struct {
		FaceMatch *bool `json:"face_match"`
	} `json:"biometric"`
}

// CheckIVR verifies a receipt and the fields opened against it. deviceSEC1
// is the request's device key, the one whose signature was verified;
// commitment is the request's holder commitment.
func CheckIVR(ctx context.Context, keys IVRKeys, m IVRMaterial, deviceSEC1 []byte, commitment string, now time.Time) (*Result, error) {
	if keys == nil {
		return nil, errors.New("ivr: this verifier does not accept identity receipts")
	}
	p, err := jose.Parse(m.IVR)
	if err != nil {
		return nil, errors.New("ivr: the receipt is not a compact JWS")
	}
	if p.Header.Typ != IVRTyp {
		return nil, errors.New("ivr: the receipt's typ is not " + IVRTyp)
	}
	if p.Header.Alg != jose.AlgES256 {
		return nil, errors.New("ivr: the receipt is not ES256")
	}
	// A cheap check before the key is looked up, which may dial: a receipt
	// whose stated exp has passed is refused unread. The exp is checked
	// again once the signature verifies.
	var pre struct {
		Exp json.Number `json:"exp"`
	}
	if p.Claims(&pre) != nil {
		return nil, errors.New("ivr: the receipt's claims are malformed")
	}
	if e, err := pre.Exp.Int64(); err != nil || e <= now.Unix() {
		return nil, errors.New("ivr: the receipt has expired")
	}
	key, err := keys.Key(ctx, p.Header.Kid)
	if err != nil {
		return nil, fmt.Errorf("ivr: the receipt key: %w", err)
	}
	// The identity verifier signs through OpenSSL, which does not emit
	// low-s, so either form of s is accepted here, as for every signature
	// made outside this verifier. The receipt's own jti keys everything
	// that counts receipts, so a malleated copy counts as the same one.
	if err := p.Verify(key.Pub); err != nil {
		return nil, errors.New("ivr: the receipt's signature does not verify")
	}
	var c ivrClaims
	if err := p.Claims(&c); err != nil {
		return nil, errors.New("ivr: the receipt's claims are malformed")
	}
	if v, err := c.V.Int64(); err != nil || v != 1 {
		return nil, errors.New("ivr: the receipt is not version 1")
	}
	if c.JTI == "" {
		return nil, errors.New("ivr: the receipt has no jti")
	}
	exp, err := c.Exp.Int64()
	if err != nil || exp <= now.Unix() {
		return nil, errors.New("ivr: the receipt has expired")
	}
	iat, err := c.Iat.Int64()
	if err != nil || iat <= 0 {
		return nil, errors.New("ivr: the receipt has no issue time")
	}
	if c.Doc.PassiveAuth == nil || !*c.Doc.PassiveAuth {
		return nil, errors.New("ivr: the document's passive authentication did not pass")
	}
	if c.Biometric.FaceMatch == nil || !*c.Biometric.FaceMatch {
		return nil, errors.New("ivr: the face did not match the document")
	}
	if len(deviceSEC1) == 0 || !holder.Equal(c.HolderBinding, holder.DeviceBinding(deviceSEC1)) {
		return nil, errors.New("ivr: the receipt is bound to another device")
	}
	if c.HolderCommitment != nil {
		if commitment == "" || !holder.Equal(*c.HolderCommitment, commitment) {
			return nil, errors.New("ivr: the receipt is bound to another holder")
		}
	}
	docExpiry, err := time.Parse(time.DateOnly, c.Doc.DocExpiry)
	if err != nil {
		return nil, errors.New("ivr: the receipt gives no document expiry")
	}
	// An expired document proves nothing, whatever the receipt's own exp:
	// its last valid day is doc_expiry (UTC).
	if !now.Before(docExpiry.AddDate(0, 0, 1)) {
		return nil, ErrIVRDocExpired
	}
	values, err := openFields(m, c.Commitments)
	if err != nil {
		return nil, err
	}
	var out []Value
	for field, v := range values {
		out = append(out, Value{Attr: ivrAttrs[field], Value: v})
	}
	if bd, ok := values["birthdate"]; ok {
		if born, err := time.Parse(time.DateOnly, bd); err == nil {
			for _, n := range []int{18, 21} {
				if AgeAtLeast(born, now, n) {
					out = append(out, Value{Attr: fmt.Sprintf("age_over_%d", n), Value: true})
				}
			}
		}
	}
	ev := map[string]any{
		"kind":       "ivr",
		"ivr_jti":    c.JTI,
		"iv_app_id":  key.AppIDHex,
		"doc_expiry": c.Doc.DocExpiry,
	}
	if c.Measurement != "" {
		ev["iv_measurement"] = c.Measurement
	}
	if c.Doc.ChipAuth != nil {
		ev["chip_auth"] = *c.Doc.ChipAuth
	}
	return &Result{Source: IVRSource, Method: "proven", Values: out,
		MaterialAt: time.Unix(iat, 0), Evidence: ev,
		DocExpiry: docExpiry, NotAfter: time.Unix(exp, 0)}, nil
}

// openFields checks every sent field against its commitment and returns
// the values by field name. Errors name the field, never its value.
func openFields(m IVRMaterial, commitments map[string]string) (map[string]string, error) {
	if len(m.Fields) == 0 {
		return nil, errors.New("ivr: no field was sent")
	}
	out := make(map[string]string, len(m.Fields))
	for name, f := range m.Fields {
		if name == ivrPortraitPresence {
			return nil, errors.New("ivr: picture_dg2 is the presence commitment and is never opened here")
		}
		if _, known := ivrAttrs[name]; !known {
			return nil, fmt.Errorf("ivr: %q is not a receipt field", name)
		}
		if name == "picture_id" {
			if !m.IncludePicture {
				return nil, errors.New("ivr: picture_id is sent only with include_picture")
			}
			if len(f.Value) > IVRMaxPicture {
				return nil, errors.New("ivr: picture_id is over 100 KiB")
			}
		}
		committed, ok := commitments[name]
		if !ok {
			return nil, fmt.Errorf("ivr: the receipt commits to no %q", name)
		}
		salt, err := jose.UnB64(f.Salt)
		if err != nil || len(salt) != 16 {
			return nil, fmt.Errorf("ivr: the salt of %q must be 16 bytes, base64url", name)
		}
		want, err := jose.UnB64(committed)
		h := sha256.New()
		h.Write([]byte(f.Value))
		h.Write(salt)
		if err != nil || subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
			return nil, fmt.Errorf("ivr: %q does not open its commitment", name)
		}
		out[name] = f.Value
	}
	return out, nil
}

// AgeAtLeast reports whether someone born on born is at least n years old
// on now's date (UTC). Someone born on 29 February reaches an age on
// 1 March in a year that is not a leap year.
func AgeAtLeast(born, now time.Time, n int) bool {
	b := born.UTC()
	u := now.UTC()
	birthday := time.Date(b.Year()+n, b.Month(), b.Day(), 0, 0, 0, 0, time.UTC)
	today := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	return !today.Before(birthday)
}

// EvidenceIVRJTI is the receipt jti an identity-document source proof's
// evidence carries ("" when absent or not a string).
func EvidenceIVRJTI(ev map[string]any) string {
	s, _ := ev["ivr_jti"].(string)
	return s
}

// EvidenceDocExpiry is the document expiry a source proof's evidence
// carries (zero when absent or malformed).
func EvidenceDocExpiry(ev map[string]any) time.Time {
	s, _ := ev["doc_expiry"].(string)
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
