// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"encoding/json"
	"strings"
	"testing"
)

// The vector shared with Wallet: both sides must produce these bytes.
func TestDeviceStatementVector(t *testing.T) {
	got, err := DeviceStatement([]string{"proof-one", "proof-two"}, "source-jti")
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"op":"credential","proofs":["` + h1 + `","` + h2 + `"],"source":"source-jti"}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if _, err := DeviceStatement(nil, "x"); err == nil {
		t.Fatal("no proofs accepted")
	}
	if _, err := DeviceStatement([]string{"p"}, ""); err == nil {
		t.Fatal("no source accepted")
	}
}

func validRequest() Request {
	var r Request
	r.ConfigurationID = ConfigurationID
	r.Proofs.JWT = []string{"a", "b"}
	r.KeyAttestations = []json.RawMessage{json.RawMessage(`"ios-statement"`), json.RawMessage(`["MIIleaf","MIIroot"]`)}
	r.SourceProof = json.RawMessage(`{"payload":"x"}`)
	r.Device = &Device{Pub: "p", Sig: "s"}
	return r
}

func TestRequestValidate(t *testing.T) {
	r := validRequest()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Request){
		"configuration":     func(r *Request) { r.ConfigurationID = "other" },
		"no proofs":         func(r *Request) { r.Proofs.JWT = nil; r.KeyAttestations = nil },
		"four proofs":       func(r *Request) { r.Proofs.JWT = []string{"a", "b", "c", "d"} },
		"attestation count": func(r *Request) { r.KeyAttestations = r.KeyAttestations[:1] },
		"attestation object": func(r *Request) {
			r.KeyAttestations[0] = json.RawMessage(`{"x":1}`)
		},
		"empty chain":     func(r *Request) { r.KeyAttestations[1] = json.RawMessage(`[]`) },
		"empty statement": func(r *Request) { r.KeyAttestations[0] = json.RawMessage(`""`) },
		"compact source":  func(r *Request) { r.SourceProof = json.RawMessage(`"a.b.c"`) },
		"no device":       func(r *Request) { r.Device = nil },
		"no device sig":   func(r *Request) { r.Device = &Device{Pub: "p"} },
	}
	for name, mutate := range bad {
		r := validRequest()
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r = validRequest()
	r.ConfigurationID = "x"
	if err := r.Validate(); !strings.HasPrefix(err.Error(), "unsupported_credential_configuration") {
		t.Errorf("configuration error: %v", err)
	}
}

// SHA-256 of "proof-one" and "proof-two", base64url, computed with openssl.
const (
	h1 = "0BUERyWCiqMEkH-5rUj8AZYWh5ANlOHMQvMbipMjuxM"
	h2 = "jKor-3lTJ3LTld5wd2xuvv1hioOhDXIq4bNNvC533Wo"
)
