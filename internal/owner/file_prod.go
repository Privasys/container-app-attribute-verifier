// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build !devkeys

package owner

import _ "embed"

//go:embed prod.json
var compiled []byte

//go:embed approver_prod.json
var approverFile []byte
