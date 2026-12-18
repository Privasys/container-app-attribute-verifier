// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import "testing"

func TestDataDirFor(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "ATTRIBUTE_VERIFIER_DATA_DIR" {
				return v
			}
			return ""
		}
	}
	for _, c := range []struct {
		name    string
		v       string
		devKeys bool
		want    string
	}{
		{"prod, unset", "", false, "/data"},
		{"prod ignores the variable", "/tmp/elsewhere", false, "/data"},
		{"dev, unset", "", true, "/data"},
		{"dev may choose", "/tmp/elsewhere", true, "/tmp/elsewhere"},
	} {
		if got := dataDirFor(env(c.v), c.devKeys); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
