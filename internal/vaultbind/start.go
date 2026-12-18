// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/owner"
	"github.com/Privasys/container-app-attribute-verifier/internal/vaultstore"
)

// Identity is the manager's header identity for one control-plane call.
type Identity interface {
	AppIdentity(ctx context.Context) (identity, challenge, evidence string, err error)
}

// Self is this verifier's own app id and image digest (OIDs 4.1 and 4.2),
// read from its own attested leaf, never from configuration.
type Self struct {
	AppIDHex       string
	ImageDigestHex string
}

// SelfFromLeaf reads OIDs 4.1 and 4.2 off the verifier's identity leaf. A
// value may be raw or wrapped in a DER OCTET STRING.
func SelfFromLeaf(der []byte) (Self, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Self{}, fmt.Errorf("vaultbind: identity leaf: %w", err)
	}
	var s Self
	for _, e := range cert.Extensions {
		v := e.Value
		var inner []byte
		if rest, err := asn1.Unmarshal(v, &inner); err == nil && len(rest) == 0 {
			v = inner
		}
		switch e.Id.String() {
		case OIDAppID:
			if len(v) == 16 {
				s.AppIDHex = hex.EncodeToString(v)
			}
		case OIDImageDigest:
			if len(v) == 32 {
				s.ImageDigestHex = hex.EncodeToString(v)
			}
		}
	}
	if s.AppIDHex == "" || s.ImageDigestHex == "" {
		return Self{}, errors.New("vaultbind: the identity leaf lacks the app id or image digest")
	}
	return s, nil
}

// The kind and name of the verifier's one vault key, as the control plane's
// grant endpoint names them. The verifier keeps nothing else in the vault
// (F5 decision 18).
const (
	KindF5HMAC = "f5-hmac"
	F5Name     = "derive"
)

// FetchGrant asks the control plane for a creation grant. The grant is only
// permission to create: the group it names counts only through vaultpins,
// and the key's policy is checked after, whoever wrote it.
func FetchGrant(ctx context.Context, client *http.Client, baseURL, appID string, id Identity, kind, name string) (Grant, error) {
	body, _ := json.Marshal(map[string]string{"kind": kind, "name": name})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(baseURL, "/")+"/api/v1/apps/"+appID+"/tee-keys/grant", bytes.NewReader(body))
	if err != nil {
		return Grant{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	h, ch, ev, err := id.AppIdentity(ctx)
	if err != nil {
		return Grant{}, fmt.Errorf("vaultbind: attested identity: %w", err)
	}
	req.Header.Set("X-Privasys-App-Identity", h)
	req.Header.Set("X-Privasys-App-Challenge", ch)
	req.Header.Set("X-Privasys-App-Evidence", ev)
	resp, err := client.Do(req)
	if err != nil {
		return Grant{}, fmt.Errorf("vaultbind: the control plane could not be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return Grant{}, fmt.Errorf("vaultbind: grant for %s %q: %d %s", kind, name, resp.StatusCode, e.Error)
	}
	var g Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		return Grant{}, fmt.Errorf("vaultbind: grant: %w", err)
	}
	return g, nil
}

// f5Handle is the one handle the verifier's key may be at.
func f5Handle(appIDHex string) string {
	return "apps.privasys.org/" + appIDHex + "/f5/derive"
}

// Start is what the verifier needs to bring its vault keys up.
type Start struct {
	Client   *http.Client
	BaseURL  string // the control plane, for grants only
	AppID    string // the app's UUID, as the control plane's path names it
	Identity Identity
	Connect  Connect
	Leaf     []byte // this verifier's identity leaf (DER)
	// Genesis approves creating keys no member holds. It must return nil
	// only after the compiled owner has approved exactly this statement
	// (the owner's wallet card). Nil: every create is refused, and missing
	// keys stop issuance with ErrKeysMissing.
	Genesis func(ctx context.Context, st GenesisStatement) error
	// Held is the group that held the key at the last good start (from the
	// volume), nil before the first. When the active group is another one,
	// the key is carried from Held and never created by genesis.
	Held *GroupRecord
	// Record keeps the active group as the next start's Held, once the
	// keys are up on it. It must not fail silently: a carry is reported
	// only after it is kept.
	Record func(GroupRecord) error
}

// Ready is the verifier's vault side, checked and ready for issuance.
type Ready struct {
	Mac     keys.Mac
	Members *Members
	// Tokens is the refreshed attestation-server bearer the vault
	// connections use, for the verifier's other RA-TLS dials.
	Tokens ratls.TokenSource
	// Handle and PolicyDigests are the F5 key and the digests of the
	// policies its agreeing members store, checked at this start: shown on
	// /status so the owner can compare them after the first start.
	Handle        string
	PolicyDigests []string
}

// R is how many members of a group of n must agree (a majority).
func R(n int) int { return n/2 + 1 }

// ErrKeysMissing means no member of the named group holds the verifier's
// vault key and no owner approval for creating it was given. Issuance stays
// off and the verifier pages: a group that lost it, or a group the control
// plane named in place of the real one, would otherwise silently replace the
// F5 key, and with it every derived key. A move to a new group is a carry,
// never a genesis.
var ErrKeysMissing = errors.New("vaultbind: vault keys missing")

// Run brings the key up. It dials the group a grant names (members count
// only once verified) and asks every member about the key. A key some
// members hold and others do not is refused. A key no member holds is
// created only after Genesis approves a statement naming it, the group and
// this release. Its stored policy must then be exactly the expected one on
// at least R members. Only then does it return the agreeing Mac.
func (s Start) Run(ctx context.Context) (*Ready, error) {
	self, err := SelfFromLeaf(s.Leaf)
	if err != nil {
		return nil, err
	}
	f5g, err := FetchGrant(ctx, s.Client, s.BaseURL, s.AppID, s.Identity, KindF5HMAC, F5Name)
	if err != nil {
		return nil, err
	}
	if f5g.AppIDHex != self.AppIDHex || f5g.Handle != f5Handle(self.AppIDHex) {
		return nil, errors.New("vaultbind: the grant is for another app or handle")
	}
	f5g.Tokens = &attTokens{tok: f5g.AttestationToken, exp: tokenExpiry(f5g.AttestationTokenExpiresAt, time.Now()), now: time.Now,
		fetch: func(ctx context.Context) (string, int64, error) {
			return FetchAttestationToken(ctx, s.Client, s.BaseURL, s.Identity)
		}}
	m, err := Dial(ctx, f5g, s.Connect)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			m.Close()
		}
	}()
	need := R(m.Size)
	if len(m.Clients) < need {
		return nil, fmt.Errorf("vaultbind: %d of %d vault members verified, %d needed: %s", len(m.Clients), m.Size, need, strings.Join(m.Refused, "; "))
	}
	handles := []string{f5g.Handle}
	carrying := s.Held != nil && s.Held.ID != f5g.Constellation.ID
	var missing []string
	if carrying {
		if err := s.carry(ctx, f5g, m, handles); err != nil {
			return nil, err
		}
	} else if missing, err = plan(ctx, m.keyMembers(), m.Size, handles); err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		st, err := m.statement(ctx, s.AppID, self, f5g, missing, time.Now())
		if err != nil {
			return nil, err
		}
		if err := requireGenesis(ctx, s.Genesis, st); err != nil {
			return nil, err
		}
		// The group must still be the one approved: the same missing keys
		// on the same members.
		again, err := plan(ctx, m.keyMembers(), m.Size, handles)
		if err != nil {
			return nil, err
		}
		now, err := m.statement(ctx, s.AppID, self, f5g, again, time.Unix(st.Created, 0))
		if err != nil {
			return nil, err
		}
		if !sameGroupAndKeys(st, now) {
			return nil, fmt.Errorf("%w: the group or the missing keys changed after the owner approved", ErrKeysMissing)
		}
		// The F5 key's material is made here and given to every member at
		// once: it never exists outside this enclave and the vaults.
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		err = create(ctx, m.keyMembers(), f5g.Handle, f5g.Grant, k)
		clear(k)
		if err != nil {
			return nil, err
		}
	}
	f5Expect := Expect{Owner: owner.Principal(), AppIDHex: self.AppIDHex, ImageDigestHex: self.ImageDigestHex, Build: newF5Policy}
	digests, err := CheckPolicyDigests(ctx, m.PolicyMembers(), f5g.Handle, f5Expect, need)
	if err != nil {
		return nil, err
	}
	if err := CheckExportable(ctx, m.KeyInfoMembers(), f5g.Handle, vault.F5DeriveExportable, need); err != nil {
		return nil, err
	}
	mac, err := vaultstore.AgreeingMac(m.MacMembers(), f5g.Handle)
	if err != nil {
		return nil, err
	}
	if s.Record != nil {
		if err := s.Record(recordOf(f5g)); err != nil {
			return nil, fmt.Errorf("vaultbind: keeping the active group: %w", err)
		}
	}
	if carrying {
		log.Printf("vaultbind: keys carried from group %s to group %s: F5 key; the old group may be retired", s.Held.ID, f5g.Constellation.ID)
	}
	ok = true
	log.Printf("vaultbind: policy of %s checked on %d+ members, digest(s) %s", f5g.Handle, need, strings.Join(digests, ", "))
	return &Ready{Mac: mac, Members: m, Tokens: f5g.Tokens, Handle: f5g.Handle, PolicyDigests: digests}, nil
}

// carry brings the verifier's key from the group Held names onto the
// active group, in the boot phase (issuance off). When the F5 key is
// missing on the active group, it is exported from at least R old members
// that agree and created at the same handle under its own grant; both
// groups' F5 keys must then Mac a fixed probe alike. Nothing here asks for
// genesis: a key the old group cannot supply stops issuance.
func (s Start) carry(ctx context.Context, f5g Grant, m *Members, handles []string) error {
	missing, err := plan(ctx, m.keyMembers(), m.Size, handles)
	if err != nil {
		return err
	}
	og := Grant{AppIDHex: f5g.AppIDHex, Handle: f5g.Handle, AttestationToken: f5g.AttestationToken, Tokens: f5g.Tokens}
	og.Constellation.ID = s.Held.ID
	og.Constellation.MRENCLAVE = s.Held.MRENCLAVE
	og.Constellation.Endpoints = s.Held.Endpoints
	om, err := Dial(ctx, og, s.Connect)
	if err != nil {
		return fmt.Errorf("%w: the old group %s: %v", ErrCarry, s.Held.ID, err)
	}
	defer om.Close()
	oneed := R(om.Size)
	if len(om.Clients) < oneed {
		return fmt.Errorf("%w: %d of %d old members verified, %d needed: %s", ErrCarry, len(om.Clients), om.Size, oneed, strings.Join(om.Refused, "; "))
	}
	if len(missing) > 0 {
		ex := make([]exporter, len(om.Clients))
		for i, c := range om.Clients {
			ex[i] = c
		}
		mat, err := agreedExport(ctx, ex, f5g.Handle, oneed)
		if err != nil {
			return err
		}
		err = create(ctx, m.keyMembers(), f5g.Handle, f5g.Grant, mat)
		clear(mat)
		if err != nil {
			return err
		}
	}
	oldMac, err := vaultstore.AgreeingMac(om.MacMembers(), f5g.Handle)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCarry, err)
	}
	newMac, err := vaultstore.AgreeingMac(m.MacMembers(), f5g.Handle)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCarry, err)
	}
	return sameF5(oldMac, newMac)
}

// GenesisLife bounds how long a genesis statement may wait for approval.
const GenesisLife = 10 * time.Minute

// statement builds the genesis statement for the missing handles over the
// group exactly as dialled: every verified member's binding-v2 id, read from
// the member itself over its pinned connection.
func (m *Members) statement(ctx context.Context, appID string, self Self, g Grant, missing []string, now time.Time) (GenesisStatement, error) {
	if strings.ReplaceAll(appID, "-", "") != self.AppIDHex {
		return GenesisStatement{}, errors.New("vaultbind: the app id is not this verifier's")
	}
	if len(m.Clients) != m.Size {
		return GenesisStatement{}, fmt.Errorf("vaultbind: only %d of %d members verified; a genesis names the whole group", len(m.Clients), m.Size)
	}
	members := make([]GenesisMember, len(m.Clients))
	for i, c := range m.Clients {
		id, err := c.GetVaultIdentity(ctx)
		if err != nil {
			return GenesisStatement{}, fmt.Errorf("vaultbind: member %d identity: %w", i, err)
		}
		members[i] = GenesisMember{MemberID: strings.ToLower(id.MemberID), Endpoint: m.Endpoints[i]}
	}
	sort.Slice(members, func(i, j int) bool { return members[i].MemberID < members[j].MemberID })
	handles := append([]string(nil), missing...)
	sort.Strings(handles)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return GenesisStatement{}, err
	}
	st := GenesisStatement{AppID: appID, ConstellationID: g.Constellation.ID, Exp: now.Add(GenesisLife).Unix(),
		Handles: handles, ImageDigest: self.ImageDigestHex, Members: members,
		MRENCLAVE: strings.ToLower(g.Constellation.MRENCLAVE), N: len(members),
		Nonce: base64.RawURLEncoding.EncodeToString(nonce), Created: now.Unix()}
	return st, st.Check()
}

// sameGroupAndKeys compares what an approval covers, apart from its nonce.
func sameGroupAndKeys(a, b GenesisStatement) bool {
	if a.AppID != b.AppID || a.ConstellationID != b.ConstellationID || a.MRENCLAVE != b.MRENCLAVE ||
		a.ImageDigest != b.ImageDigest || a.N != b.N || len(a.Members) != len(b.Members) || len(a.Handles) != len(b.Handles) {
		return false
	}
	for i := range a.Members {
		if a.Members[i] != b.Members[i] {
			return false
		}
	}
	for i := range a.Handles {
		if a.Handles[i] != b.Handles[i] {
			return false
		}
	}
	return true
}

// requireGenesis passes only when the owner approved exactly st.
func requireGenesis(ctx context.Context, genesis func(context.Context, GenesisStatement) error, st GenesisStatement) error {
	if genesis == nil {
		return fmt.Errorf("%w on group %s (%s): %s; creating them needs the owner's approval", ErrKeysMissing, st.ConstellationID, st.MRENCLAVE, strings.Join(st.Handles, ", "))
	}
	if err := genesis(ctx, st); err != nil {
		return fmt.Errorf("%w on group %s: the owner did not approve: %v", ErrKeysMissing, st.ConstellationID, err)
	}
	return nil
}

func newF5Policy(o vault.Principal, t vault.AttestationProfile) vault.KeyPolicy {
	return vault.NewF5DerivePolicy(o, t, true)
}

func sameGroup(a, b Grant) bool {
	return a.Constellation.ID == b.Constellation.ID && strings.EqualFold(a.Constellation.MRENCLAVE, b.Constellation.MRENCLAVE)
}

// keyMember is what creating a key asks of a verified member.
type keyMember interface {
	GetPolicyRaw(ctx context.Context, handle string) (json.RawMessage, uint32, error)
	CreateKey(ctx context.Context, handle string, material []byte, grant string) (uint64, error)
}

func (m *Members) keyMembers() []keyMember {
	out := make([]keyMember, len(m.Clients))
	for i, c := range m.Clients {
		out[i] = c
	}
	return out
}

// holders reports how many verified members hold handle, and how many
// answered at all. size is the whole group: an unreachable or unverified
// member counts as not answering.
func holders(ctx context.Context, ms []keyMember, size int, handle string) (held, answered int, err error) {
	for _, c := range ms {
		_, _, gerr := c.GetPolicyRaw(ctx, handle)
		switch {
		case gerr == nil:
			held++
			answered++
		case vault.IsKeyNotFound(gerr):
			answered++
		}
	}
	if answered < size {
		return held, answered, fmt.Errorf("vaultbind: only %d of %d members answered for %s; not creating while any is unreachable", answered, size, handle)
	}
	return held, answered, nil
}

// plan asks every member about every handle and returns the handles no
// member holds. A handle some members hold and others do not is refused: an
// incomplete create or move, never something to paper over. Every member of
// the group must answer, so a create never happens beside an unreachable
// member that might hold the key.
func plan(ctx context.Context, ms []keyMember, size int, handles []string) ([]string, error) {
	var missing []string
	for _, h := range handles {
		held, _, err := holders(ctx, ms, size, h)
		if err != nil {
			return nil, err
		}
		switch {
		case held == size:
		case held > 0:
			return nil, fmt.Errorf("vaultbind: %s is on %d of %d members: a partial create or move, refusing to continue", h, held, size)
		default:
			missing = append(missing, h)
		}
	}
	return missing, nil
}

// create puts the same material on every member under one grant.
func create(ctx context.Context, ms []keyMember, handle, grant string, material []byte) error {
	for i, c := range ms {
		if _, err := c.CreateKey(ctx, handle, material, grant); err != nil {
			return fmt.Errorf("vaultbind: creating %s on member %d: %w (the key is now partial; the owner must clear it)", handle, i, err)
		}
	}
	return nil
}

// LeafFromB64 decodes the manager's standard-base64 identity leaf.
func LeafFromB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
