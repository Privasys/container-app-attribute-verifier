// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/owner"
)

// GenesisDomain prefixes the canonical statement before it is hashed into
// the approval's target.
const GenesisDomain = "privasys-av-genesis/v1\n"

// OpGenesis is the binding-v2 operation of a genesis approval. Vaults refuse
// it for every operation of theirs; only the verifier accepts it.
const OpGenesis = "av_genesis"

// GenesisMember is one member of the group as the verifier dialled it.
type GenesisMember struct {
	MemberID string `json:"member_id"` // binding-v2 member id, 64 lowercase hex
	Endpoint string `json:"endpoint"`  // host:port, for display
}

// GenesisStatement is what the owner approves before any key is created:
// the keys, the group exactly as dialled, and this release.
type GenesisStatement struct {
	AppID           string          `json:"app_id"` // dashed lowercase UUID
	ConstellationID string          `json:"constellation_id"`
	Exp             int64           `json:"exp"`
	Handles         []string        `json:"handles"`      // sorted
	ImageDigest     string          `json:"image_digest"` // 64 lowercase hex
	Members         []GenesisMember `json:"members"`      // sorted by member_id
	MRENCLAVE       string          `json:"mrenclave"`    // 64 lowercase hex
	N               int             `json:"n"`
	Nonce           string          `json:"nonce"` // 43 base64url characters
	// Created is when the verifier made the statement: an approval issued
	// before it is refused. Not part of the hashed object.
	Created int64 `json:"-"`
}

var (
	uuidRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nonceRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// endpointRE is host:port with a hostname or IPv4 address, the form the
	// wallet reads.
	endpointRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$`)
)

// ApprovalSkew is how far privasys.id's clock may run behind this
// verifier's: an approval issued up to this long before the statement's
// creation time still counts.
const ApprovalSkew = 30 * time.Second

// Check validates the statement's shapes, which the wallet checks too.
func (s GenesisStatement) Check() error {
	switch {
	case !uuidRE.MatchString(s.AppID):
		return errors.New("genesis: app_id is not a lowercase dashed UUID")
	case !hex64RE.MatchString(s.ImageDigest) || !hex64RE.MatchString(s.MRENCLAVE):
		return errors.New("genesis: image_digest and mrenclave are 64 lowercase hex")
	case s.ConstellationID == "" || strings.ContainsAny(s.ConstellationID, "\n\r"):
		return errors.New("genesis: no constellation id")
	case !nonceRE.MatchString(s.Nonce):
		return errors.New("genesis: nonce is not 43 base64url characters")
	case s.Exp <= 0:
		return errors.New("genesis: no expiry")
	case s.N != len(s.Members) || s.N == 0:
		return errors.New("genesis: n must equal the number of members")
	case len(s.Handles) == 0 || !slices.IsSorted(s.Handles):
		return errors.New("genesis: handles must be present and sorted")
	}
	for i, m := range s.Members {
		if !hex64RE.MatchString(m.MemberID) {
			return errors.New("genesis: a member id is not 64 lowercase hex")
		}
		if !endpointRE.MatchString(m.Endpoint) {
			return errors.New("genesis: a member endpoint is not host:port")
		}
		if i > 0 && s.Members[i-1].MemberID >= m.MemberID {
			return errors.New("genesis: members must be sorted by member_id, without repeats")
		}
	}
	return nil
}

// Target is hex SHA-256 of the domain and the JCS form of the statement: the
// binding's target line.
func (s GenesisStatement) Target() (string, error) {
	if err := s.Check(); err != nil {
		return "", err
	}
	c, err := jose.Canonical(s)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(append([]byte(GenesisDomain), c...))
	return hex.EncodeToString(h[:]), nil
}

// memberIDs are the statement's member ids, sorted.
func (s GenesisStatement) memberIDs() []string {
	ids := make([]string, len(s.Members))
	for i, m := range s.Members {
		ids[i] = m.MemberID
	}
	return ids
}

// bindingText is privasys.id's binding v2 text for a genesis approval
// (idp internal/vaultbinding), built from the statement and the token's own
// sub, nonce and exp, exactly as a vault rebuilds a vault approval.
func bindingText(s GenesisStatement, sub, nonce string, exp int64) (string, error) {
	target, err := s.Target()
	if err != nil {
		return "", err
	}
	if sub == "" || nonce == "" || exp <= 0 {
		return "", errors.New("genesis: sub, nonce and exp are required")
	}
	return bindingTextFor(s.memberIDs(), s.AppID, target, sub, nonce, exp)
}

func bindingTextFor(members []string, handle, target, sub, nonce string, exp int64) (string, error) {
	lines := []string{"privasys-vault-approval/v2", strconv.Itoa(len(members))}
	lines = append(lines, members...)
	lines = append(lines, OpGenesis, handle, target, "0", "oidc:0:"+sub, "-", nonce, strconv.FormatInt(exp, 10))
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r") {
			return "", errors.New("genesis: a value contains a line break")
		}
	}
	return strings.Join(lines, "\n"), nil
}

// approvalClaims are the vault-approval token's claims.
type approvalClaims struct {
	Iss     string   `json:"iss"`
	Sub     string   `json:"sub"`
	Aud     string   `json:"aud"`
	Iat     int64    `json:"iat"`
	Exp     int64    `json:"exp"`
	Typ     string   `json:"typ"`
	Amr     []string `json:"amr"`
	VaultOp string   `json:"vault_op"`
	Nonce   string   `json:"nonce"`
}

// spentApprovals makes each approval single-use until it expires.
type spentApprovals struct {
	mu    sync.Mutex
	until map[[32]byte]int64
}

func (s *spentApprovals) spend(text string, exp, now int64) bool {
	h := sha256.Sum256([]byte(text))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = map[[32]byte]int64{}
	}
	for k, t := range s.until {
		if t <= now {
			delete(s.until, k)
		}
	}
	if _, used := s.until[h]; used {
		return false
	}
	s.until[h] = exp
	return true
}

// VerifyGenesisApproval checks privasys.id's approval token for exactly this
// statement: signed by a compiled privasys.id key, for this profile's
// platform audience, by the compiled owner with a passkey, issued after the
// statement was made and expiring no later than it, with vault_op equal to
// the binding text rebuilt here, and not used before.
func VerifyGenesisApproval(token string, s GenesisStatement, ap owner.Approver, ownerSub string, now time.Time, spent *spentApprovals) error {
	p, err := jose.Parse(token)
	if err != nil {
		return fmt.Errorf("genesis approval: %w", err)
	}
	key, ok := ap.Keys[p.Header.Kid]
	if p.Header.Alg != "ES256" || !ok {
		return errors.New("genesis approval: not signed by a compiled privasys.id key")
	}
	if err := p.Verify(key); err != nil {
		return fmt.Errorf("genesis approval: %w", err)
	}
	var c approvalClaims
	if err := p.Claims(&c); err != nil {
		return fmt.Errorf("genesis approval: %w", err)
	}
	switch {
	case c.Iss != owner.Issuer:
		return errors.New("genesis approval: not from privasys.id")
	case c.Aud != ap.Audience:
		return errors.New("genesis approval: not for this platform")
	case c.Typ != "at+jwt":
		return errors.New("genesis approval: not an approval token")
	case !slices.Contains(c.Amr, "webauthn"):
		return errors.New("genesis approval: not approved with a passkey")
	case c.Sub != ownerSub:
		return errors.New("genesis approval: not the owner")
	case c.Iat < s.Created-int64(ApprovalSkew/time.Second):
		return errors.New("genesis approval: issued before the statement (more than 30 s of clock difference with privasys.id)")
	case c.Exp <= now.Unix():
		return errors.New("genesis approval: expired")
	case c.Exp > s.Exp:
		return errors.New("genesis approval: outlives the statement")
	}
	text, err := bindingText(s, c.Sub, c.Nonce, c.Exp)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(text))
	if subtle.ConstantTimeCompare([]byte(jose.B64(sum[:])), []byte(c.VaultOp)) != 1 {
		return errors.New("genesis approval: for another statement")
	}
	if !spent.spend(text, c.Exp, now.Unix()) {
		return errors.New("genesis approval: already used")
	}
	return nil
}
