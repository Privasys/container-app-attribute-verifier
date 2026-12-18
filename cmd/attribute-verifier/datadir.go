// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import "log"

// prodDataDir is where a production build keeps its data: the mount point
// of the app's encrypted volume.
const prodDataDir = "/data"

// dataDirFor is the verifier's data directory. A production build always
// uses /data and ignores ATTRIBUTE_VERIFIER_DATA_DIR, so a host cannot point
// it at a folder outside the encrypted volume (where a planted config.json
// could lift the runtime hold). A dev build may still choose it.
func dataDirFor(getenv func(string) string, devKeys bool) string {
	v := getenv("ATTRIBUTE_VERIFIER_DATA_DIR")
	if devKeys {
		if v == "" {
			return prodDataDir
		}
		return v
	}
	if v != "" {
		log.Printf("attribute-verifier: ATTRIBUTE_VERIFIER_DATA_DIR=%q is ignored: a production build keeps its data in %s", v, prodDataDir)
	}
	return prodDataDir
}
