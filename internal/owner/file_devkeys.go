// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build devkeys

package owner

import _ "embed"

//go:embed dev.json
var compiled []byte

//go:embed approver_dev.json
var approverFile []byte
