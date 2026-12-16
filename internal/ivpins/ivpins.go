// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package ivpins is the compiled list of identity verifiers whose receipts
// (IVRs) the verifier accepts as source material. The verifier dials each
// one itself over RA-TLS to learn its receipt key, so where it dials and
// which app it must find there come only from this list, never from a
// request, the control plane or the environment. The production binary
// reads prod.json and a dev-keys binary dev.json. Each is a JSON array of
// {"app_id_hex", "host", "port"}; an empty array is valid and means no
// receipt is accepted.
package ivpins

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// Pin is one accepted identity verifier.
type Pin struct {
	// AppIDHex is the verifier's app id, the value of OID
	// 1.3.6.1.4.1.65230.4.1 in its RA-TLS leaf: 32 lowercase hex.
	AppIDHex string `json:"app_id_hex"`
	// Host and Port are where it is dialled; Host is also the TLS server
	// name and the HTTP Host header.
	Host string `json:"host"`
	Port int    `json:"port"`
}

var (
	appRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// Parse reads a pin list strictly: a JSON array of entries with exactly the
// three fields, lowercase hex app ids, lowercase DNS host names, ports in
// range, and no app id twice.
func Parse(raw []byte) ([]Pin, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var pins []Pin
	if err := dec.Decode(&pins); err != nil {
		return nil, fmt.Errorf("ivpins: %w", err)
	}
	if dec.More() {
		return nil, errors.New("ivpins: trailing data")
	}
	if pins == nil {
		return nil, errors.New("ivpins: the list must be a JSON array")
	}
	seen := map[string]bool{}
	for i, p := range pins {
		if !appRE.MatchString(p.AppIDHex) {
			return nil, fmt.Errorf("ivpins: entry %d: app_id_hex must be 32 lowercase hex", i)
		}
		if len(p.Host) > 253 || !hostRE.MatchString(p.Host) {
			return nil, fmt.Errorf("ivpins: entry %d: host must be a lowercase DNS name", i)
		}
		if p.Port <= 0 || p.Port > 65535 {
			return nil, fmt.Errorf("ivpins: entry %d: port out of range", i)
		}
		if seen[p.AppIDHex] {
			return nil, fmt.Errorf("ivpins: entry %d repeats an app id", i)
		}
		seen[p.AppIDHex] = true
	}
	return pins, nil
}

// Accepted returns this binary's pins. It panics on a malformed list, which
// the package tests rule out for both lists before any build ships.
func Accepted() []Pin {
	pins, err := Parse(list)
	if err != nil {
		panic(err)
	}
	return pins
}

// Allowed reports whether an app id is on this binary's list.
func Allowed(appIDHex string) bool {
	for _, p := range Accepted() {
		if p.AppIDHex == appIDHex {
			return true
		}
	}
	return false
}
