// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build !devkeys

package keys

import "errors"

// DevKeys is false in every production build: this binary has no local key
// path and derives its keys from the vault key only.
const DevKeys = false

// LocalMac does not exist in a production build.
func LocalMac(string, []byte) (Mac, error) {
	return nil, errors.New("keys: this build derives its keys from the vault only")
}
