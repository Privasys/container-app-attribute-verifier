// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build !devkeys

package vaultpins

import _ "embed"

// List names the file this binary reads, for messages and CI.
const List = "prod.txt"

//go:embed prod.txt
var list string
