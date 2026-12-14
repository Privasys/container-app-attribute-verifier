// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package owner

import (
	"encoding/json"
	"os"
	"testing"
)

// Both files parse, whichever one this binary embeds, and the owner is
// written exactly as the control plane writes it ({"Oidc":{issuer,sub}}).
func TestBothFilesParse(t *testing.T) {
	for _, f := range []string{"prod.json", "dev.json"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		raw, _ := json.Marshal(p)
		var shape map[string]map[string]any
		if err := json.Unmarshal(raw, &shape); err != nil || len(shape) != 1 || len(shape["Oidc"]) != 2 {
			t.Fatalf("%s: principal %s", f, raw)
		}
	}
	Principal()
}

func TestParseRefusals(t *testing.T) {
	for _, bad := range []string{
		`{"issuer":"https://privasys.id"}`,
		`{"issuer":"https://evil.example","sub":"r2C7Km0L2j0TbNuIPWd2Jaxs"}`,
		`{"issuer":"https://privasys.id","sub":"short"}`,
		`{"issuer":"https://privasys.id","sub":"has space in it here"}`,
		`{"issuer":"https://privasys.id","sub":"r2C7Km0L2j0TbNuIPWd2Jaxs","name":"x"}`,
		`{"issuer":"https://privasys.id","sub":"r2C7Km0L2j0TbNuIPWd2Jaxs"} {}`,
		`not json`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// Both approver files parse, each kid is privasys.id's for its key, and
// each profile names its own platform audience.
func TestApproverFiles(t *testing.T) {
	for f, aud := range map[string]string{"approver_prod.json": "privasys-platform", "approver_dev.json": "privasys-platform-test"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		a, err := ParseApprover(b)
		if err != nil || a.Audience != aud || a.Keys["exk2mVMk7Qo"] == nil {
			t.Fatalf("%s: %+v %v", f, a, err)
		}
	}
	CompiledApprover()
	for _, bad := range []string{
		`{"audience":"app:x","keys":[]}`,
		`{"audience":"privasys-platform","keys":[]}`,
		`{"audience":"privasys-platform","keys":[{"alg":"ES256","crv":"P-256","kid":"wrongkid","kty":"EC","x":"uYQyySTR8E2YSXvdmpZNqTI9ZN8s49pXsYJsKAaz-g8","y":"g-n-WB1A9ZJcniv4lRe4xWTfEJ4Ras4mfsf1NXotVhA"}]}`,
		`{"audience":"privasys-platform","keys":[],"extra":1}`,
	} {
		if _, err := ParseApprover([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
