// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build !devkeys

package ivpins

import "testing"

// A production binary reads prod.json only, so no app id that is only on
// the dev list (a dev identity verifier) is accepted by it, and the dev list
// is not what it embeds.
func TestProdBuildRefusesDevAppIDs(t *testing.T) {
	if List != "prod.json" {
		t.Fatalf("a production build reads %s", List)
	}
	if string(list) != string(mustRead(t, "prod.json")) {
		t.Fatal("a production build does not embed prod.json")
	}
	prod := map[string]bool{}
	for _, p := range readList(t, "prod.json") {
		prod[p.AppIDHex] = true
	}
	for _, p := range readList(t, "dev.json") {
		if !prod[p.AppIDHex] && Allowed(p.AppIDHex) {
			t.Fatalf("a production build accepts the dev identity verifier %s", p.AppIDHex)
		}
	}
	// Whatever the dev list holds today, an app id absent from prod.json is
	// refused: here one that a dev list could name.
	if Allowed(appA) && !prod[appA] {
		t.Fatal("a production build accepts an app id prod.json does not name")
	}
}
