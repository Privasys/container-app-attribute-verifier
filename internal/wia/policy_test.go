// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package wia

import "testing"

func TestPolicyCountsUntilStrict(t *testing.T) {
	var p Policy
	for _, i := range []*Info{
		{Level: "unverified", Platform: "android", WalletVersion: "1.9.0"},
		{Level: "unverified", Platform: "android", WalletVersion: "1.9.0"},
		{Level: "", Platform: "ios", WalletVersion: "1.9.1"},
		{Level: "unverified"},
	} {
		if err := p.Check(i); err != nil {
			t.Fatalf("refused before any platform is strict: %v", err)
		}
	}
	if err := p.Check(&Info{Level: "strongbox", Platform: "android"}); err != nil {
		t.Fatal(err)
	}
	got := p.TakeCounts()
	want := []string{"android 1.9.0 2", "ios 1.9.1 1", "none none 1"}
	if len(got) != len(want) {
		t.Fatalf("counts %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("counts %v, want %v", got, want)
		}
	}
	if len(p.TakeCounts()) != 0 {
		t.Fatal("counts not reset")
	}

	p.SetStrict([]string{"ios"})
	if err := p.Check(&Info{Level: "unverified", Platform: "ios"}); err == nil {
		t.Fatal("unverified iOS accepted once iOS is strict")
	}
	if err := p.Check(&Info{Level: "", Platform: "ios"}); err == nil {
		t.Fatal("a missing level accepted once iOS is strict")
	}
	if err := p.Check(&Info{Level: "unverified"}); err == nil {
		t.Fatal("no platform accepted once any platform is strict")
	}
	if err := p.Check(&Info{Level: "unverified", Platform: "android"}); err != nil {
		t.Fatalf("android refused while only iOS is strict: %v", err)
	}
	if err := p.Check(&Info{Level: "app-attest", Platform: "ios"}); err != nil {
		t.Fatalf("a verified iOS WIA refused: %v", err)
	}
	if ValidatePlatforms([]string{"ios", "android"}) != nil || ValidatePlatforms([]string{"windows"}) == nil {
		t.Fatal("platform validation")
	}
}
