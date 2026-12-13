// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keys

import "testing"

// Without the devkeys tag there is no local key path; with it, the local
// Mac derives a pair that survives a restart from the same volume.
func TestLocalMacFollowsTheBuild(t *testing.T) {
	dir := t.TempDir()
	mac, err := LocalMac(dir)
	if !DevKeys {
		if err == nil || mac != nil {
			t.Fatal("a production build has a local key path")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	a, err := DerivePair(mac)
	if err != nil {
		t.Fatal(err)
	}
	mac2, _ := LocalMac(dir)
	b, _ := DerivePair(mac2)
	if a.ES256.Kid != b.ES256.Kid || a.MLDSA.Kid != b.MLDSA.Kid {
		t.Fatal("the dev pair changed across a restart on the same volume")
	}
	other, _ := LocalMac(t.TempDir())
	c, _ := DerivePair(other)
	if c.ES256.Kid == a.ES256.Kid {
		t.Fatal("a fresh dev volume gave the same keys")
	}
}
