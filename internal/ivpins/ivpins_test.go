// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package ivpins

import (
	"os"
	"testing"
)

const appA = "0123456789abcdef0123456789abcdef"
const appB = "fedcba9876543210fedcba9876543210"

func readList(t *testing.T, f string) []Pin {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := Parse(b)
	if err != nil {
		t.Fatalf("%s: %v", f, err)
	}
	return pins
}

// Both lists parse, whichever one this binary embeds; an empty list is a
// valid list.
func TestBothListsParse(t *testing.T) {
	readList(t, "prod.json")
	readList(t, "dev.json")
	Accepted()
	if pins, err := Parse([]byte("[]")); err != nil || len(pins) != 0 {
		t.Fatalf("empty list: %v %v", pins, err)
	}
}

// No identity verifier is on both lists: a dev verifier never counts in a
// production binary, and the reverse.
func TestListsAreDisjoint(t *testing.T) {
	prod := map[string]bool{}
	for _, p := range readList(t, "prod.json") {
		prod[p.AppIDHex] = true
	}
	for _, p := range readList(t, "dev.json") {
		if prod[p.AppIDHex] {
			t.Fatalf("%s is on both lists", p.AppIDHex)
		}
	}
}

func TestParse(t *testing.T) {
	pins, err := Parse([]byte(`[{"app_id_hex":"` + appA + `","host":"iv.apps.privasys.org","port":443},
		{"app_id_hex":"` + appB + `","host":"iv-dev.example.org","port":8443}]`))
	if err != nil || len(pins) != 2 || pins[1].Port != 8443 || pins[0].Host != "iv.apps.privasys.org" {
		t.Fatalf("%+v %v", pins, err)
	}
	for _, bad := range []string{
		``,
		`null`,
		`{}`,
		`[] []`,
		`[{"app_id_hex":"` + appA + `","host":"iv.example.org"}]`,
		`[{"app_id_hex":"` + appA + `","host":"iv.example.org","port":0}]`,
		`[{"app_id_hex":"` + appA + `","host":"iv.example.org","port":65536}]`,
		`[{"app_id_hex":"` + appA[:30] + `","host":"iv.example.org","port":443}]`,
		`[{"app_id_hex":"0123456789ABCDEF0123456789ABCDEF","host":"iv.example.org","port":443}]`,
		`[{"app_id_hex":"` + appA + `","host":"IV.example.org","port":443}]`,
		`[{"app_id_hex":"` + appA + `","host":"localhost","port":443}]`,
		`[{"app_id_hex":"` + appA + `","host":"iv.example.org/x","port":443}]`,
		`[{"app_id_hex":"` + appA + `","host":"iv.example.org:443","port":443}]`,
		`[{"app_id_hex":"` + appA + `","host":"iv.example.org","port":443,"tee":"tdx"}]`,
		`[{"app_id_hex":"` + appA + `","host":"a.example.org","port":443},{"app_id_hex":"` + appA + `","host":"b.example.org","port":443}]`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestAllowedFollowsTheCompiledList(t *testing.T) {
	for _, p := range Accepted() {
		if !Allowed(p.AppIDHex) {
			t.Fatalf("%s not allowed", p.AppIDHex)
		}
	}
	if Allowed("") || Allowed("00000000000000000000000000000000") {
		t.Fatal("an unlisted app id allowed")
	}
}

func mustRead(t *testing.T, f string) []byte {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
