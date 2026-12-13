// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package release holds the F5 cut-off switch (plan section 8). Before the
// cut-off the verifier behaves as today: one ES256 key at 5.4.3, compact
// proofs, /disclose. After it: the derived pair at 5.4.3 and 5.4.4,
// dual-signed source proofs, credentials over OpenID4VCI, no /disclose, and
// the old key verify-only for the 409 check.
//
// Dev builds (devkeys) cut over now. A production build cuts over only in
// the release whose preconditions are met: privasys.id's F5 presentation
// path live, then a wallet able to present over it as the enforced
// minimum, then this switch, with Security's review and Bertrand's go.
package release

import "github.com/Privasys/container-app-attribute-verifier/internal/keys"

// CutOff is true when this build runs the F5 cut-off behaviour.
const CutOff = keys.DevKeys
