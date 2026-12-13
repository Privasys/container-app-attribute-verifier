// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package vaultpins is the compiled list of vault builds the verifier
// talks to. The verifier dials the vaults itself, so no runtime or control
// plane check covers those calls: a vault member's answers count only after
// its RA-TLS quote matches a MRENCLAVE listed here. The production binary
// reads prod.txt and a dev-keys binary dev.txt; CI checks every line against
// the enclave-vaults release it names.
package vaultpins

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Pin is one accepted vault build.
type Pin struct {
	Release   string // enclave-vaults release tag, vault-vX.Y.Z
	MRENCLAVE [32]byte
}

var (
	tagRE = regexp.MustCompile(`^vault-v([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})$`)
	hexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// MinRelease is the oldest vault release that may be pinned: earlier builds
// predate the fixes the verifier relies on. It does not rest on how old
// releases are labelled on GitHub; CI's prerelease check comes on top.
const MinRelease = "vault-v0.62.0"

var minVersion = [3]int{0, 62, 0}

// atLeastFloor reports whether a well-formed tag is MinRelease or later.
func atLeastFloor(tag string) bool {
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return false
	}
	for i := 0; i < 3; i++ {
		v, _ := strconv.Atoi(m[i+1])
		if v != minVersion[i] {
			return v > minVersion[i]
		}
	}
	return true
}

// Parse reads a pin list: comment lines start with #, every other non-blank
// line is "<tag> <mrenclave>". Duplicate tags or measurements are refused.
func Parse(text string) ([]Pin, error) {
	var pins []Pin
	tags, mrs := map[string]bool{}, map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || !tagRE.MatchString(f[0]) || !hexRE.MatchString(f[1]) {
			return nil, fmt.Errorf("vaultpins: line %d is not \"vault-vX.Y.Z <64 lowercase hex>\"", n)
		}
		if !atLeastFloor(f[0]) {
			return nil, fmt.Errorf("vaultpins: line %d names a vault release before %s", n, MinRelease)
		}
		if tags[f[0]] || mrs[f[1]] {
			return nil, fmt.Errorf("vaultpins: line %d repeats a release or a measurement", n)
		}
		tags[f[0]], mrs[f[1]] = true, true
		var p Pin
		p.Release = f[0]
		hex.Decode(p.MRENCLAVE[:], []byte(f[1]))
		pins = append(pins, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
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

// Allowed reports whether a measurement is on this binary's list.
func Allowed(mrenclave []byte) bool {
	if len(mrenclave) != 32 {
		return false
	}
	for _, p := range Accepted() {
		if [32]byte(mrenclave) == p.MRENCLAVE {
			return true
		}
	}
	return false
}
