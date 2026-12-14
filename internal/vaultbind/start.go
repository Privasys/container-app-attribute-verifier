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
	"net/http"
	"strings"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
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

// Kinds and names of the verifier's vault keys, as the control plane's
// grant endpoint names them.
const (
	KindAnchor = "anchor"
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

// expectedHandle is the one handle a kind and name may be at.
func expectedHandle(appIDHex, kind, name string) string {
	if kind == KindF5HMAC {
		return "apps.privasys.org/" + appIDHex + "/f5/derive"
	}
	return "apps.privasys.org/" + appIDHex + "/anchors/" + name
}

// Start is what the verifier needs to bring its vault keys up.
type Start struct {
	Client   *http.Client
	BaseURL  string // the control plane, for grants only
	AppID    string // the app's UUID, as the control plane's path names it
	Identity Identity
	Connect  Connect
	Leaf     []byte   // this verifier's identity leaf (DER)
	Anchors  []string // anchor names: status-, receipts-, issuance-<instance>
}

// Ready is the verifier's vault side, checked and ready for issuance.
type Ready struct {
	Mac     keys.Mac
	Anchor  anchor.Anchor
	Members *Members
}

// R is the quorum size for a group of n.
func R(n int) int { return n/2 + 1 }

// Run brings the keys up: it dials the group a grant names (members count
// only once verified), creates a key no member holds, refuses a key some
// members hold and others do not, and requires every key's stored policy to
// be exactly the expected one on at least R members. Only then does it
// return the agreeing Mac and the anchor.
func (s Start) Run(ctx context.Context) (*Ready, error) {
	self, err := SelfFromLeaf(s.Leaf)
	if err != nil {
		return nil, err
	}
	f5g, err := FetchGrant(ctx, s.Client, s.BaseURL, s.AppID, s.Identity, KindF5HMAC, F5Name)
	if err != nil {
		return nil, err
	}
	if f5g.AppIDHex != self.AppIDHex || f5g.Handle != expectedHandle(self.AppIDHex, KindF5HMAC, F5Name) {
		return nil, errors.New("vaultbind: the grant is for another app or handle")
	}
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
	f5Expect := Expect{Owner: owner.Principal(), AppIDHex: self.AppIDHex, ImageDigestHex: self.ImageDigestHex, Build: newF5Policy}
	anchorExpect := f5Expect
	anchorExpect.Build = newAnchorPolicy

	// The F5 key's material is made here and given to every member at once:
	// it never exists outside this enclave and the vaults.
	if err := m.ensure(ctx, f5g, func() ([]byte, error) {
		k := make([]byte, 32)
		_, err := rand.Read(k)
		return k, err
	}); err != nil {
		return nil, err
	}
	if err := CheckPolicy(ctx, m.PolicyMembers(), f5g.Handle, f5Expect, need); err != nil {
		return nil, err
	}
	for _, name := range s.Anchors {
		h := expectedHandle(self.AppIDHex, KindAnchor, name)
		if err := m.ensureByHandle(ctx, h, func() (Grant, error) {
			g, err := FetchGrant(ctx, s.Client, s.BaseURL, s.AppID, s.Identity, KindAnchor, name)
			if err == nil && (g.AppIDHex != self.AppIDHex || g.Handle != h || !sameGroup(g, f5g)) {
				err = errors.New("vaultbind: the anchor grant is for another app, handle or group")
			}
			return g, err
		}, func() ([]byte, error) { return vault.AnchorGenesisMaterial(), nil }); err != nil {
			return nil, err
		}
		if err := CheckPolicy(ctx, m.PolicyMembers(), h, anchorExpect, need); err != nil {
			return nil, err
		}
	}
	mac, err := vaultstore.AgreeingMac(m.MacMembers(), f5g.Handle)
	if err != nil {
		return nil, err
	}
	q, err := m.Quorum()
	if err != nil {
		return nil, err
	}
	a, err := vaultstore.NewAnchor(q, self.AppIDHex)
	if err != nil {
		return nil, err
	}
	ok = true
	return &Ready{Mac: mac, Anchor: a, Members: m}, nil
}

func newAnchorPolicy(o vault.Principal, t vault.AttestationProfile) vault.KeyPolicy {
	return vault.NewAnchorPolicy(o, t, true)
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

// ensure creates g's key when no member holds it, with the same material on
// every member, and refuses a partial key: some members holding it and others
// not is an incomplete create or a move, never something to paper over.
func (m *Members) ensure(ctx context.Context, g Grant, material func() ([]byte, error)) error {
	return ensureByHandle(ctx, m.keyMembers(), m.Size, g.Handle, func() (Grant, error) { return g, nil }, material)
}

func (m *Members) ensureByHandle(ctx context.Context, handle string, grant func() (Grant, error), material func() ([]byte, error)) error {
	return ensureByHandle(ctx, m.keyMembers(), m.Size, handle, grant, material)
}

func ensureByHandle(ctx context.Context, ms []keyMember, size int, handle string, grant func() (Grant, error), material func() ([]byte, error)) error {
	held, _, err := holders(ctx, ms, size, handle)
	if err != nil {
		return err
	}
	switch {
	case held == size:
		return nil
	case held > 0:
		return fmt.Errorf("vaultbind: %s is on %d of %d members: a partial create or move, refusing to continue", handle, held, size)
	}
	g, err := grant()
	if err != nil {
		return err
	}
	k, err := material()
	if err != nil {
		return err
	}
	for i, c := range ms {
		if _, err := c.CreateKey(ctx, handle, k, g.Grant); err != nil {
			return fmt.Errorf("vaultbind: creating %s on member %d: %w (the key is now partial; the owner must clear it)", handle, i, err)
		}
	}
	return nil
}

// LeafFromB64 decodes the manager's standard-base64 identity leaf.
func LeafFromB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
