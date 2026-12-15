// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// The seal's preimage is apart from every state hash's: those start with
// 0x00 or 0x01 (receipt tree), a label then a zero byte (issuance chain),
// or "{" (status JSON).
func TestMovedDomain(t *testing.T) {
	if Moved != sha256.Sum256([]byte(MovedLabel)) {
		t.Fatal("Moved is not SHA-256(MovedLabel)")
	}
	if MovedLabel[0] != 'p' || strings.ContainsRune(MovedLabel, 0) {
		t.Fatalf("MovedLabel %q must start with 'p' and hold no zero byte", MovedLabel)
	}
}
