// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultpins

import (
	"os"
	"strings"
	"testing"
)

const mrA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const mrB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// Both lists parse, whichever one this binary embeds.
func TestBothListsParse(t *testing.T) {
	for _, f := range []string{"prod.txt", "dev.txt"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	Accepted()
}

func TestParse(t *testing.T) {
	pins, err := Parse("# c\n\nvault-v0.63.0 " + mrA + "\n  vault-v0.64.0   " + mrB + "  \n")
	if err != nil || len(pins) != 2 || pins[1].Release != "vault-v0.64.0" || pins[0].MRENCLAVE[0] != 0xaa {
		t.Fatalf("%+v %v", pins, err)
	}
	for _, bad := range []string{
		"vault-v0.63.0",
		"vault-v0.63.0 " + mrA + " extra",
		"vault-v0.63 " + mrA,
		"v0.63.0 " + mrA,
		"vault-v0.63.0 " + strings.ToUpper(mrA),
		"vault-v0.63.0 " + mrA[:62],
		"vault-v0.63.0 " + mrA + "\nvault-v0.63.0 " + mrB,
		"vault-v0.63.0 " + mrA + "\nvault-v0.64.0 " + mrA,
	} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestAllowed(t *testing.T) {
	if Allowed(make([]byte, 31)) || Allowed(nil) {
		t.Fatal("a wrong-length measurement allowed")
	}
	for _, p := range Accepted() {
		if !Allowed(p.MRENCLAVE[:]) {
			t.Fatalf("%s not allowed", p.Release)
		}
	}
	z := make([]byte, 32)
	if Allowed(z) {
		t.Fatal("an unlisted measurement allowed")
	}
}
