// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package release holds the F5 cut-off switch (plan section 8). Before the
// cut-off the verifier behaved as it did then: one ES256 key at 5.4.3,
// compact proofs, /disclose. After it: the derived pair at 5.4.3 and 5.4.4,
// dual-signed source proofs, credentials over OpenID4VCI, no /disclose, and
// the old key verify-only for the 409 check.
//
// Dev builds (devkeys) cut over first. Production builds cut over from this
// release: privasys.id's F5 presentation path is live (dormant until its
// F5 settings are set), and wallet 1.5.44 is the enforced minimum.
package release

// CutOff is true when this build runs the F5 cut-off behaviour: every build
// from the F5 cut-off release on.
const CutOff = true
