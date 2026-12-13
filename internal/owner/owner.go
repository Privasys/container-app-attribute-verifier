// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package owner is the compiled owner of the verifier's vault keys (the
// anchors and the F5 derivation key): the only principal who may promote a
// new release onto them. It is compiled, not taken from the control plane,
// so a control plane that wrote itself in as owner fails the start-up
// policy check instead of gaining the power to promote an image of its
// choosing. The production binary reads prod.json, a dev-keys binary
// dev.json; each holds exactly {"issuer", "sub"}.
package owner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

// Issuer is the only identity provider an owner may be at.
const Issuer = "https://privasys.id"

var subRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

type file struct {
	Issuer string `json:"issuer"`
	Sub    string `json:"sub"`
}

// Parse reads an owner file strictly: exactly the two fields, the privasys.id
// issuer and a subject of the platform's form.
func Parse(raw []byte) (vault.Principal, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f file
	if err := dec.Decode(&f); err != nil {
		return vault.Principal{}, fmt.Errorf("owner: %w", err)
	}
	if dec.More() {
		return vault.Principal{}, errors.New("owner: trailing data")
	}
	if f.Issuer != Issuer {
		return vault.Principal{}, fmt.Errorf("owner: issuer must be %s", Issuer)
	}
	if !subRE.MatchString(f.Sub) {
		return vault.Principal{}, errors.New("owner: the subject is not of the platform's form")
	}
	return vault.Principal{Oidc: &vault.OidcPrincipal{Issuer: f.Issuer, Sub: f.Sub}}, nil
}

// Principal returns this binary's owner. It panics on a malformed file,
// which the package tests rule out for both files before any build ships.
func Principal() vault.Principal {
	p, err := Parse(compiled)
	if err != nil {
		panic(err)
	}
	return p
}
