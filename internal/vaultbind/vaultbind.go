// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package vaultbind connects the verifier to its vault group with
// enclave-vaults-client and hands vaultstore what it asks for: one
// MacMember per member.
//
// Order matters (Security, 2026-12-13): a member's answers are counted only
// after its RA-TLS evidence matched a MRENCLAVE compiled into this binary
// (vaultpins) and the Privasys attestation server confirmed the quote. The
// control plane supplies endpoints and a token for the attestation server;
// neither decides who counts. A member that fails either check never
// reaches AgreeingMac.
package vaultbind

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"

	"enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/vaultpins"
	"github.com/Privasys/container-app-attribute-verifier/internal/vaultstore"
)

// Constellation is the vault group in a control-plane grant response.
type Constellation struct {
	ID        string   `json:"id"`
	Endpoints []string `json:"endpoints"`
	MRENCLAVE string   `json:"mrenclave"`
	Threshold int      `json:"threshold"`
}

// Grant is the control plane's tee-keys grant response, the fields the
// verifier uses.
type Grant struct {
	Grant            string        `json:"grant"`
	Handle           string        `json:"handle"`
	AppIDHex         string        `json:"app_id_hex"`
	Constellation    Constellation `json:"constellation"`
	AttestationToken string        `json:"attestation_token"`
	// AttestationTokenExpiresAt is when AttestationToken stops being
	// accepted (unix seconds; 0 when the control plane does not say).
	AttestationTokenExpiresAt int64 `json:"attestation_token_expires_at"`
	// Tokens, when set, gives the attestation-server bearer for every
	// connection to the group, refreshed before it expires: a member is
	// redialled (and its quote verified again) whenever its connection
	// drops, long after the grant's own token has expired. Nil: the grant's
	// token, for as long as it lasts.
	Tokens ratls.TokenSource `json:"-"`
}

// Connect is how a connection to a member is opened: the manager's
// EgressIdentity.ConnectCompat on the platform, so the verifier presents its
// own attested identity without holding the identity key.
type Connect func(host string, port int, opts *ratls.Options) (*ratls.Client, error)

// Members is the verified part of the group.
type Members struct {
	Clients []*vault.Client
	// Endpoints are the verified members' endpoints, in Clients' order.
	Endpoints []string
	// Size is the group size, which R is taken from: the unreachable or
	// unverified members still count in n.
	Size int
	// Refused names each endpoint left out and why, for logs.
	Refused []string
}

// policyFor is the verification policy for one member: the MRENCLAVE must
// be on this binary's compiled list, and the Privasys attestation server
// (compiled into ratls) must confirm the quote. Debug images are refused.
func policyFor(mrenclaveHex, attToken string) (*ratls.VerificationPolicy, error) {
	mre, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(mrenclaveHex)))
	if err != nil || len(mre) != 32 {
		return nil, errors.New("vaultbind: the group's MRENCLAVE is not 32 bytes of hex")
	}
	if !vaultpins.Allowed(mre) {
		return nil, fmt.Errorf("vaultbind: vault build %x is not on this binary's list (%s)", mre, vaultpins.List)
	}
	if attToken == "" {
		return nil, errors.New("vaultbind: no attestation-server token")
	}
	return &ratls.VerificationPolicy{
		TEE:               ratls.TeeTypeSGX,
		MRENCLAVE:         mre,
		QuoteVerification: ratls.QuoteVerification{Base: ratls.PrivasysServers(ratls.StaticToken(attToken))},
	}, nil
}

// Dial connects to every endpoint of the grant's group and keeps the
// members that pass the policy. It refuses outright when the group's build
// is not on the compiled list.
func Dial(ctx context.Context, g Grant, connect Connect) (*Members, error) {
	if connect == nil {
		return nil, errors.New("vaultbind: no manager connection (not on the platform)")
	}
	eps := g.Constellation.Endpoints
	if len(eps) < 2 {
		return nil, fmt.Errorf("vaultbind: %d vault endpoints, at least 2 needed", len(eps))
	}
	pol, err := policyFor(g.Constellation.MRENCLAVE, g.AttestationToken)
	if err != nil {
		return nil, err
	}
	if g.Tokens != nil {
		pol.QuoteVerification.Base = ratls.PrivasysServers(g.Tokens)
	}
	m := &Members{Size: len(eps)}
	seen := map[string]bool{}
	for _, ep := range eps {
		host, port, err := splitEndpoint(ep)
		if err != nil || seen[ep] {
			m.Refused = append(m.Refused, fmt.Sprintf("%q: not a distinct host:port", ep))
			continue
		}
		seen[ep] = true
		c, err := vault.Dial(ctx, vault.VaultRegistration{ID: ep, Endpoint: net.JoinHostPort(host, strconv.Itoa(port)), Status: "static"},
			vault.DialOptions{Connect: connect, VaultPolicy: pol})
		if err != nil {
			m.Refused = append(m.Refused, fmt.Sprintf("%s: %v", ep, err))
			continue
		}
		m.Clients = append(m.Clients, c)
		m.Endpoints = append(m.Endpoints, ep)
	}
	return m, nil
}

func splitEndpoint(ep string) (string, int, error) {
	host, p, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil || host == "" {
		return "", 0, errors.New("bad endpoint")
	}
	port, err := strconv.Atoi(p)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, errors.New("bad port")
	}
	return host, port, nil
}

// Close closes every member connection.
func (m *Members) Close() {
	for _, c := range m.Clients {
		c.Close()
	}
}

// MacMembers adapts the verified members for vaultstore.AgreeingMac.
func (m *Members) MacMembers() []vaultstore.MacMember {
	out := make([]vaultstore.MacMember, len(m.Clients))
	for i, c := range m.Clients {
		out[i] = macMember{c}
	}
	return out
}

type macMember struct{ c *vault.Client }

func (m macMember) Mac(ctx context.Context, handle string, msg []byte) ([]byte, error) {
	out, _, err := m.c.Mac(ctx, handle, msg)
	return out, err
}

// The OIDs a verifier TEE principal must require: its app id and image
// digest, nothing else.
const (
	OIDAppID       = "1.3.6.1.4.1.65230.4.1"
	OIDImageDigest = "1.3.6.1.4.1.65230.4.2"
)

// VaultDefaultKeyTTLSeconds is the vault's DEFAULT_KEY_TTL_SECONDS (30 days),
// which it writes into a policy created without a lifetime.
const VaultDefaultKeyTTLSeconds = vault.DefaultKeyTTLSeconds

// AttestationServerURL is the only attestation server a verifier TEE
// principal may name.
const AttestationServerURL = "https://as.privasys.org/verify"

// PolicyMember is what the policy check asks of a verified member.
type PolicyMember interface {
	GetPolicyRaw(ctx context.Context, handle string) (json.RawMessage, uint32, error)
	CanonicalPolicy(ctx context.Context, policy json.RawMessage) (json.RawMessage, string, error)
}

// Expect is the policy a key must hold, from values this binary knows
// itself: the compiled owner and its own attested app id and image digest.
type Expect struct {
	Owner vault.Principal
	// AppIDHex and ImageDigestHex are this verifier's own OID 4.1 and 4.2
	// values (lowercase hex), read from its own attestation.
	AppIDHex       string
	ImageDigestHex string
	// Build is the vault's only shape for the key, vault.NewF5DerivePolicy
	// with owner promotion on.
	Build func(owner vault.Principal, tee vault.AttestationProfile) vault.KeyPolicy
}

// ErrPolicy means a key's stored policy is not exactly the one this
// verifier expects: issuance must not start.
var ErrPolicy = errors.New("vaultbind: a vault key's policy is not the expected one")

// checkTees validates the key's TEE principals: each requires exactly this
// verifier's app id and one image digest, names only the Privasys
// attestation server, and at least one is this release. The others are
// older releases awaiting retire, or this release again under other runtime
// measurements: a runtime roll promotes the running release on the new
// runtime's RTMRs beside the old ones (dev 2026-12-16, tdx-v0.2.178-dev).
func (e Expect) checkTees(tees []vault.Principal) error {
	if len(tees) == 0 {
		return errors.New("no TEE principal")
	}
	own := 0
	for i, p := range tees {
		if p.Tee == nil || p.Oidc != nil || p.Holder != nil || p.Credential != nil {
			return fmt.Errorf("TEE principal %d is not a TEE profile", i)
		}
		t := p.Tee
		if len(t.AttestationServers) != 1 || t.AttestationServers[0].URL != AttestationServerURL {
			return fmt.Errorf("TEE principal %d names other attestation servers", i)
		}
		if err := tdxPinned(t.Measurements); err != nil {
			return fmt.Errorf("TEE principal %d: %v", i, err)
		}
		if len(t.RequiredOIDs) != 2 {
			return fmt.Errorf("TEE principal %d requires %d OIDs, want exactly 4.1 and 4.2", i, len(t.RequiredOIDs))
		}
		var app, img string
		for _, o := range t.RequiredOIDs {
			switch o.OID {
			case OIDAppID:
				app = o.Value
			case OIDImageDigest:
				img = o.Value
			}
		}
		if app != e.AppIDHex {
			return fmt.Errorf("TEE principal %d is for another app", i)
		}
		if len(img) != 64 || strings.ToLower(img) != img {
			return fmt.Errorf("TEE principal %d has no image digest", i)
		}
		if img == e.ImageDigestHex {
			own++
		}
	}
	if own == 0 {
		return errors.New("no TEE principal is this release")
	}
	return nil
}

// tdxPinned requires a TEE principal to pin at least one runtime, and every
// runtime it pins to be a full TDX identity: MRTD, RTMR1 and RTMR2, each 48
// bytes in lowercase hex. OIDs 4.1 and 4.2 are asserted by the runtime in
// its own certificate, so a principal without a measurement pin (or with an
// SGX MRENCLAVE beside it) would let a runtime Privasys did not build claim
// this verifier's identity and derive its F5 key (Security, 2026-12-18).
func tdxPinned(ms []vault.Measurement) error {
	if len(ms) == 0 {
		return errors.New("pins no runtime measurement")
	}
	for j, m := range ms {
		if m.Mrenclave != "" || m.Tdx == nil {
			return fmt.Errorf("measurement %d is not a TDX identity", j)
		}
		for name, v := range map[string]string{"mrtd": m.Tdx.Mrtd, "rtmr1": m.Tdx.Rtmr1, "rtmr2": m.Tdx.Rtmr2} {
			if b, err := hex.DecodeString(v); err != nil || len(b) != 48 || strings.ToLower(v) != v {
				return fmt.Errorf("measurement %d has no 48-byte %s", j, name)
			}
		}
	}
	return nil
}

// CheckPolicy requires at least need members to hold, under handle, exactly
// the expected policy: the TEE principals are validated by checkTees, and
// everything else (owner, operations, conditions, mutability) must equal
// e.Build's shape, compared by the vault's own canonical digest so defaults
// cannot hide a difference. Any member holding something else is a failure,
// whatever the others say.
func CheckPolicy(ctx context.Context, members []PolicyMember, handle string, e Expect, need int) error {
	_, err := CheckPolicyDigests(ctx, members, handle, e, need)
	return err
}

// CheckPolicyDigests is CheckPolicy, also returning the policy digests the
// agreeing members store (distinct, sorted), so the owner can compare them
// with what was approved after a start. Members may differ only in their
// TEE principals, during a roll.
func CheckPolicyDigests(ctx context.Context, members []PolicyMember, handle string, e Expect, need int) ([]string, error) {
	if e.Build == nil || need < 1 || e.AppIDHex == "" || e.ImageDigestHex == "" {
		return nil, errors.New("vaultbind: no expected policy")
	}
	agree := 0
	seen := map[string]bool{}
	var errs []error
	for i, m := range members {
		raw, _, err := m.GetPolicyRaw(ctx, handle)
		if err != nil {
			errs = append(errs, fmt.Errorf("member %d: %w", i, err))
			continue
		}
		// Policies hold no secret (owner, TEE measurements, rules); log what
		// each member stores, so the owner and Security can read exactly what
		// a create wrote.
		log.Printf("vaultbind: stored policy of %s on member %d: %s", handle, i, raw)
		var stored vault.KeyPolicy
		if err := json.Unmarshal(raw, &stored); err != nil {
			return nil, fmt.Errorf("%w: %s on member %d: %v", ErrPolicy, handle, i, err)
		}
		if err := e.checkTees(stored.Principals.Tees); err != nil {
			return nil, fmt.Errorf("%w: %s on member %d: %v", ErrPolicy, handle, i, err)
		}
		want := e.Build(e.Owner, *stored.Principals.Tees[0].Tee)
		want.Principals.Tees = stored.Principals.Tees
		// The vault stores an unset key lifetime as its default (normalise_policy);
		// put the want side in that stored form so CanonicalPolicy accepts it.
		// It does not make the key expire: the vault exempts the F5
		// derivation key from expiry.
		if want.Lifecycle.TTLSeconds == 0 {
			want.Lifecycle.TTLSeconds = VaultDefaultKeyTTLSeconds
		}
		wantJSON, err := json.Marshal(want)
		if err != nil {
			return nil, err
		}
		// The vault's pd digests the policy as sent, which leaves fields out
		// at their defaults; GetPolicy writes every field. Compare the stored
		// policy with the policy the vault returns, every field written.
		canon, _, err := m.CanonicalPolicy(ctx, wantJSON)
		if err != nil {
			errs = append(errs, fmt.Errorf("member %d: %w", i, err))
			continue
		}
		wantDigest, err := vault.PolicyDigestJSON(canon)
		if err != nil {
			return nil, fmt.Errorf("%w: %s on member %d: canonical form: %v", ErrPolicy, handle, i, err)
		}
		got, err := vault.PolicyDigestJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %s on member %d: %v", ErrPolicy, handle, i, err)
		}
		if got != wantDigest {
			return nil, fmt.Errorf("%w: %s on member %d", ErrPolicy, handle, i)
		}
		log.Printf("vaultbind: policy digest of %s on member %d: %s", handle, i, got)
		seen[got] = true
		agree++
	}
	if agree < need {
		return nil, fmt.Errorf("vaultbind: %d of %d needed members confirmed the policy of %s: %w", agree, need, handle, errors.Join(errs...))
	}
	digests := make([]string, 0, len(seen))
	for d := range seen {
		digests = append(digests, d)
	}
	sort.Strings(digests)
	return digests, nil
}

// PolicyMembers adapts the verified members for CheckPolicy.
func (m *Members) PolicyMembers() []PolicyMember {
	out := make([]PolicyMember, len(m.Clients))
	for i, c := range m.Clients {
		out[i] = c
	}
	return out
}

// KeyInfoReader is the member call the exportable check needs.
type KeyInfoReader interface {
	GetKeyInfo(ctx context.Context, handle string) (vault.KeyInfo, error)
}

// CheckExportable requires at least need members to report the key's
// exportable flag as want, and every answering member to agree. The flag is
// fixed at create and is not part of the policy, so CheckPolicy cannot see
// it: the F5 derivation key must be exportable (its enclave's export is
// what moves it to a new group).
func CheckExportable(ctx context.Context, members []KeyInfoReader, handle string, want bool, need int) error {
	agree := 0
	var errs []error
	for i, m := range members {
		info, err := m.GetKeyInfo(ctx, handle)
		if err != nil {
			errs = append(errs, fmt.Errorf("member %d: %w", i, err))
			continue
		}
		log.Printf("vaultbind: exportable flag of %s on member %d: %v", handle, i, info.Exportable)
		if info.Exportable != want {
			return fmt.Errorf("%w: %s on member %d is exportable=%v, want %v", ErrPolicy, handle, i, info.Exportable, want)
		}
		agree++
	}
	if agree < need {
		return fmt.Errorf("vaultbind: %d of %d needed members confirmed the exportable flag of %s: %w", agree, need, handle, errors.Join(errs...))
	}
	return nil
}

// KeyInfoMembers adapts the verified members for CheckExportable.
func (m *Members) KeyInfoMembers() []KeyInfoReader {
	out := make([]KeyInfoReader, len(m.Clients))
	for i, c := range m.Clients {
		out[i] = c
	}
	return out
}
