// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build devkeys

package ivpins

import "testing"

// A dev-keys binary reads dev.json only.
func TestDevBuildReadsTheDevList(t *testing.T) {
	if List != "dev.json" || string(list) != string(mustRead(t, "dev.json")) {
		t.Fatalf("a dev-keys build reads %s", List)
	}
}
