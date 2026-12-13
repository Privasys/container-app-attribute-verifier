// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build devkeys

package keys

import (
	"crypto/hmac"
	"crypto/sha256"
)

// DevKeys reports that this binary was built with the dev-keys tag: only
// images released under a -dev tag are, and their measurement differs from
// every production image.
const DevKeys = true

// LocalMac stands in for the vault on the dev verifier until its F5 vault
// key exists: HMAC-SHA256 under a 32-byte secret on the sealed volume. A
// lost dev volume starts empty (F5 decision 4). Dev keys are never pinned
// on privasys.id production or in any SDK default.
func LocalMac(dir string) (Mac, error) {
	secret, err := Secret32(dir, "dev_derive_key")
	if err != nil {
		return nil, err
	}
	return func(msg []byte) ([]byte, error) {
		m := hmac.New(sha256.New, secret[:])
		m.Write(msg)
		return m.Sum(nil), nil
	}, nil
}
