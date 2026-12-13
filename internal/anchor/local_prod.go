// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build !devkeys

package anchor

import "errors"

// LocalAvailable is false in production builds: there is no local anchor,
// only the vault's, so without it issuance stays off.
const LocalAvailable = false

// Local always fails in a production build.
func Local(dir string) (Anchor, Blobs, error) {
	return nil, nil, errors.New("anchor: no local anchor in a production build; only the vault anchor")
}
