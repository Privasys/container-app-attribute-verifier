// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package lifetime

import (
	"testing"
	"time"
)

// Month rounding needs every lifetime to be at least two months, or a
// credential could round into the past (oid4vci.MinLifetime).
func TestEveryLifetimeAtLeastTwoMonths(t *testing.T) {
	for a, c := range classes {
		if c.Max < 62*day {
			t.Errorf("%s: %v is under two months", a, c.Max)
		}
	}
}

func TestAgreedValues(t *testing.T) {
	cases := map[string]time.Duration{
		"email": 3 * 365 * day, "phone_number": 2 * 365 * day, "name": 2 * 365 * day,
		"address": 365 * day, "document_number": 10 * 365 * day,
	}
	for a, want := range cases {
		got, _, err := For([]string{a})
		if err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", a, got, err, want)
		}
	}
}

func TestShortestWinsAndDocumentFlag(t *testing.T) {
	d, byDoc, err := For([]string{"email", "address"})
	if err != nil || d != Address || byDoc {
		t.Fatalf("email+address: %v %v %v", d, byDoc, err)
	}
	d, byDoc, err = For([]string{"email", "given_name_id"})
	if err != nil || d != Email || !byDoc {
		t.Fatalf("email+given_name_id: %v %v %v", d, byDoc, err)
	}
}

func TestRefusals(t *testing.T) {
	for _, a := range []string{"birthdate", "nationality", "document_valid", "age_band", "unknown"} {
		if _, _, err := For([]string{a}); err == nil {
			t.Errorf("%s accepted", a)
		}
	}
	if _, _, err := For(nil); err == nil {
		t.Error("no attribute accepted")
	}
	if _, err := Check([]string{"sex"}, time.Time{}); err != ErrNoDocExpiry {
		t.Errorf("document attribute without expiry: %v", err)
	}
	if _, err := Check([]string{"sex"}, time.Now().AddDate(3, 0, 0)); err != nil {
		t.Errorf("document attribute with expiry: %v", err)
	}
}
