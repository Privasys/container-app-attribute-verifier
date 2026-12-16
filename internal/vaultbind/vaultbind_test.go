// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/vaultstore"
)

const (
	appID = "304e0fe62f80473aa8c768916de8db65"
	img   = "dce77d3da385a135dc4ece6c2b184a3581c4ad8f963477db53090dd513c8814c"
	old   = "7a1bd460f690c89abf644c435b1083ffd704db17da172745a70bbda6c8e64e5f"
)

func testOwner() vault.Principal {
	return vault.Principal{Oidc: &vault.OidcPrincipal{Issuer: "https://privasys.id", Sub: "owner-sub"}}
}

func tee(digest string) vault.Principal {
	return vault.Principal{Tee: &vault.AttestationProfile{
		Name:               "av",
		AttestationServers: []vault.AttestationServer{{URL: AttestationServerURL}},
		RequiredOIDs:       []vault.OidRequirement{{OID: OIDAppID, Value: appID}, {OID: OIDImageDigest, Value: digest}},
	}}
}

func expect() Expect {
	return Expect{Owner: testOwner(), AppIDHex: appID, ImageDigestHex: img,
		Build: func(o vault.Principal, t vault.AttestationProfile) vault.KeyPolicy {
			return vault.NewAnchorPolicy(o, t, true)
		}}
}

// member stores one policy and canonicalises as the vault does: pd is the
// digest of the JSON as sent, and the policy returned is the vault's form
// (vaultForm, by the sent JSON's digest, when set; else the JSON as sent).
type member struct {
	raw       json.RawMessage
	err       error
	vaultForm map[string]json.RawMessage
}

func (m member) GetPolicyRaw(context.Context, string) (json.RawMessage, uint32, error) {
	return m.raw, 1, m.err
}

func (m member) CanonicalPolicy(_ context.Context, p json.RawMessage) (json.RawMessage, string, error) {
	d, err := vault.PolicyDigestJSON(p)
	if f, ok := m.vaultForm[d]; ok {
		return f, d, err
	}
	return p, d, err
}

// storedF5 is an F5 derivation key's policy exactly as a dev vault member
// (vault-v0.64.0) returned it from GetPolicy on 2026-12-15: every field
// written, where the typed Go form leaves empty ones out.
const storedF5 = `{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"r2C7Km0L2j0TbNuIPWd2JaxsayWawjP7jvRtMlBzVPw","required_roles":[]}},"managers":[],"auditors":[],"tees":[{"Tee":{"name":"app:privasys-attribute-verifier / TDX","measurements":[{"Tdx":{"mrtd":"f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3","rtmr1":"85229833eab715a9b8dbca227dabfa50c24a965d244e8934ca11f14451757888b4ecf407a946b7b432c0835a54092e83","rtmr2":"596af2f7e8a4f849ccbeff4ab374b6ba05cbc4f02bde555bea3321b0bfddb8784ff2fcf48c50dd20869f98bc1f77e898"}}],"attestation_servers":[{"url":"https://as.privasys.org/verify","pinned_spki_sha256_hex":null}],"required_oids":[{"oid":"1.3.6.1.4.1.65230.4.2","value":"37ff822ddd355dffc3603c4d9877ebadbf22d1fede64406366d14b82a43ba150"},{"oid":"1.3.6.1.4.1.65230.4.1","value":"304e0fe62f80473aa8c768916de8db65"}],"acceptable_tcb_statuses":["ConfigurationAndSWHardeningNeeded"]}}]},"operations":[{"ops":["Mac","ExportKey"],"principals":["AnyTee"],"requires":[]},{"ops":["PromoteProfile"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"],"operation_bound":true,"fresh_for_seconds":300,"binding":2}}]}],"mutability":{"owner_can":[],"manager_can":[],"immutable":["Operations","Mutability","Owner"]},"lifecycle":{"ttl_seconds":2592000,"auto_migrate_to_next_attestation_profile":false}}`

// The vault's pd covers the policy as sent, not the stored form: the check
// must compare the stored policy with the vault's returned form.
func TestCheckPolicyStoredForm(t *testing.T) {
	ctx := context.Background()
	e := Expect{
		Owner:          vault.Principal{Oidc: &vault.OidcPrincipal{Issuer: "https://privasys.id", Sub: "r2C7Km0L2j0TbNuIPWd2JaxsayWawjP7jvRtMlBzVPw"}},
		AppIDHex:       appID,
		ImageDigestHex: "37ff822ddd355dffc3603c4d9877ebadbf22d1fede64406366d14b82a43ba150",
		Build:          newF5Policy,
	}
	var st vault.KeyPolicy
	if err := json.Unmarshal([]byte(storedF5), &st); err != nil {
		t.Fatal(err)
	}
	want := e.Build(e.Owner, *st.Principals.Tees[0].Tee)
	want.Principals.Tees = st.Principals.Tees
	want.Lifecycle.TTLSeconds = VaultDefaultKeyTTLSeconds
	sent, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	d, err := vault.PolicyDigestJSON(sent)
	if err != nil {
		t.Fatal(err)
	}
	m := member{raw: json.RawMessage(storedF5), vaultForm: map[string]json.RawMessage{d: json.RawMessage(storedF5)}}
	if err := CheckPolicy(ctx, []PolicyMember{m, m, m}, "h", e, 2); err != nil {
		t.Fatalf("the vault's own stored form refused: %v", err)
	}
	// A stored policy that differs from the vault's form of the expected one
	// is still refused.
	other := strings.Replace(storedF5, `"ops":["Mac","ExportKey"]`, `"ops":["Mac","ExportKey","Sign"]`, 1)
	bad := member{raw: json.RawMessage(other), vaultForm: m.vaultForm}
	if err := CheckPolicy(ctx, []PolicyMember{bad, bad, bad}, "h", e, 2); !errors.Is(err, ErrPolicy) {
		t.Fatalf("a wider stored policy: got %v, want ErrPolicy", err)
	}
}

// stored stores p as the vault would: an unset lifetime becomes the
// vault's default (normalise_policy).
func stored(t *testing.T, p vault.KeyPolicy) member {
	if p.Lifecycle.TTLSeconds == 0 {
		p.Lifecycle.TTLSeconds = VaultDefaultKeyTTLSeconds
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return member{raw: raw}
}

func TestCheckPolicy(t *testing.T) {
	ctx := context.Background()
	good := vault.NewAnchorPolicy(testOwner(), *tee(img).Tee, true)
	ok := stored(t, good)
	if err := CheckPolicy(ctx, []PolicyMember{ok, ok, ok}, "h", expect(), 2); err != nil {
		t.Fatalf("exact policy: %v", err)
	}
	// An older release awaiting retire may stay beside this one.
	two := good
	two.Principals.Tees = []vault.Principal{tee(old), tee(img)}
	if err := CheckPolicy(ctx, []PolicyMember{stored(t, two), stored(t, two)}, "h", expect(), 2); err != nil {
		t.Fatalf("with an older release: %v", err)
	}
	// One member down still passes when enough confirm; too few fails.
	down := member{err: errors.New("unreachable")}
	if err := CheckPolicy(ctx, []PolicyMember{ok, down, ok}, "h", expect(), 2); err != nil {
		t.Fatalf("one down: %v", err)
	}
	if err := CheckPolicy(ctx, []PolicyMember{ok, down, down}, "h", expect(), 2); err == nil || errors.Is(err, ErrPolicy) {
		t.Fatalf("too few: %v", err)
	}

	bad := map[string]vault.KeyPolicy{}
	p := good
	p.Principals.Owner = vault.Principal{Oidc: &vault.OidcPrincipal{Issuer: "https://privasys.id", Sub: "someone-else"}}
	bad["another owner"] = p
	p = vault.NewAnchorPolicy(testOwner(), *tee(img).Tee, false)
	bad["no owner promote"] = p
	p = good
	p.Mutability = vault.Mutability{}
	bad["mutable"] = p
	p = good
	p.Operations = append(append([]vault.OperationRule{}, good.Operations...), vault.OperationRule{Ops: []vault.Operation{"ExportKey"}, Principals: []vault.PrincipalRef{vault.RefOwner()}})
	bad["an extra operation"] = p
	p = good
	p.Principals.Tees = []vault.Principal{tee(old)}
	bad["not this release"] = p
	p = good
	other := tee(img)
	other.Tee.RequiredOIDs[0].Value = strings.Repeat("0", 32)
	p.Principals.Tees = []vault.Principal{other}
	bad["another app"] = p
	p = good
	extra := tee(img)
	extra.Tee.RequiredOIDs = append(extra.Tee.RequiredOIDs, vault.OidRequirement{OID: "1.3.6.1.4.1.65230.5.4.1", Value: "x"})
	p.Principals.Tees = []vault.Principal{extra}
	bad["an extra OID"] = p
	p = good
	srv := tee(img)
	srv.Tee.AttestationServers = []vault.AttestationServer{{URL: "https://evil.example/verify"}}
	p.Principals.Tees = []vault.Principal{srv}
	bad["another attestation server"] = p
	p = good
	p.Principals.Tees = nil
	bad["no TEE"] = p
	p = good
	p.Lifecycle.TTLSeconds = 7776000
	bad["another lifetime"] = p
	for name, p := range bad {
		// A single member holding it is enough to refuse.
		if err := CheckPolicy(ctx, []PolicyMember{ok, ok, stored(t, p)}, "h", expect(), 2); !errors.Is(err, ErrPolicy) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := CheckPolicy(ctx, []PolicyMember{ok}, "h", Expect{}, 1); err == nil {
		t.Fatal("an empty expectation passed")
	}
}

func TestMapErr(t *testing.T) {
	for _, tc := range []struct {
		in   error
		want error
	}{
		{vault.ErrAnchorConflict, anchor.ErrConflict},
		{vault.ErrAnchorUnsynced, anchor.ErrUnsynced},
		{vault.ErrAnchorMismatch, anchor.ErrMismatch},
	} {
		// Through vaultstore's adapter, as the verifier sees it.
		a, err := vaultstore.NewAnchor(quorumOf(mapErr(tc.in)), appID)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := a.Load("status-ab"); !errors.Is(err, tc.want) {
			t.Fatalf("%v: %v", tc.in, err)
		}
	}
	// Too few members accepted a write: transient, retried, never mapped to
	// a mismatch or a conflict.
	e := mapErr(vault.ErrAnchorQuorum)
	if errors.Is(e, vaultstore.ErrQuorumMismatch) || errors.Is(e, vaultstore.ErrQuorumConflict) || !errors.Is(e, vault.ErrAnchorQuorum) {
		t.Fatalf("quorum error mapped to %v", e)
	}
}

type errQuorum struct{ err error }

func (q errQuorum) AnchorLoad(context.Context, string) (uint64, [32]byte, bool, error) {
	return 0, [32]byte{}, false, q.err
}
func (q errQuorum) AnchorAdvance(context.Context, string, uint64, [32]byte, [32]byte) error {
	return q.err
}
func quorumOf(err error) vaultstore.Quorum { return errQuorum{err} }

// No vault build is on the compiled list yet, so no group is accepted, and
// a malformed or missing value is refused before any connection.
func TestPolicyFor(t *testing.T) {
	for _, tc := range []struct{ mre, tok string }{
		{strings.Repeat("ab", 32), "tok"},
		{"zz", "tok"},
		{strings.Repeat("ab", 31), "tok"},
	} {
		if _, err := policyFor(tc.mre, tc.tok); err == nil {
			t.Fatalf("%q accepted", tc.mre)
		}
	}
	if _, err := Dial(context.Background(), Grant{Constellation: Constellation{Endpoints: []string{"a:1", "b:2"}, MRENCLAVE: strings.Repeat("ab", 32)}, AttestationToken: "t"}, nil); err == nil {
		t.Fatal("dialled without a manager connection")
	}
	if _, _, err := splitEndpoint("host"); err == nil {
		t.Fatal("an endpoint without a port accepted")
	}
	if _, _, err := splitEndpoint("host:70000"); err == nil {
		t.Fatal("a bad port accepted")
	}
}

type infoMember struct {
	exportable bool
	err        error
}

func (m infoMember) GetKeyInfo(context.Context, string) (vault.KeyInfo, error) {
	return vault.KeyInfo{Exportable: m.exportable}, m.err
}

func TestCheckExportable(t *testing.T) {
	ctx := context.Background()
	yes, no, down := infoMember{exportable: true}, infoMember{}, infoMember{err: errors.New("unreachable")}
	if err := CheckExportable(ctx, []KeyInfoReader{yes, yes, down}, "f5", true, 2); err != nil {
		t.Fatalf("exportable F5 key: %v", err)
	}
	if err := CheckExportable(ctx, []KeyInfoReader{no, no, no}, "anchor", false, 2); err != nil {
		t.Fatalf("non-exportable anchor: %v", err)
	}
	if err := CheckExportable(ctx, []KeyInfoReader{yes, no, yes}, "f5", true, 2); !errors.Is(err, ErrPolicy) {
		t.Fatalf("one member disagrees: %v", err)
	}
	if err := CheckExportable(ctx, []KeyInfoReader{no, no, no}, "f5", true, 2); !errors.Is(err, ErrPolicy) {
		t.Fatalf("a stranded F5 key: %v", err)
	}
	if err := CheckExportable(ctx, []KeyInfoReader{yes, down, down}, "f5", true, 2); err == nil || errors.Is(err, ErrPolicy) {
		t.Fatalf("too few: %v", err)
	}
	if !vault.F5DeriveExportable {
		t.Fatal("the client's F5 derivation key is not exportable")
	}
}

// A runtime roll promotes the running release on the new runtime's
// measurements beside the old ones: two TEE principals for this release,
// both accepted (dev 2026-12-16).
func TestCheckPolicyReleaseOnTwoRuntimes(t *testing.T) {
	ctx := context.Background()
	oldRT, newRT := tee(img), tee(img)
	oldRT.Tee.Measurements = []vault.Measurement{{Tdx: &vault.TdxMeasurement{Mrtd: strings.Repeat("a", 96), Rtmr1: strings.Repeat("1", 96), Rtmr2: strings.Repeat("2", 96)}}}
	newRT.Tee.Measurements = []vault.Measurement{{Tdx: &vault.TdxMeasurement{Mrtd: strings.Repeat("a", 96), Rtmr1: strings.Repeat("3", 96), Rtmr2: strings.Repeat("4", 96)}}}
	p := vault.NewAnchorPolicy(testOwner(), *oldRT.Tee, true)
	p.Principals.Tees = []vault.Principal{oldRT, newRT, tee(old)}
	m := stored(t, p)
	if err := CheckPolicy(ctx, []PolicyMember{m, m, m}, "h", expect(), 2); err != nil {
		t.Fatalf("this release on two runtimes refused: %v", err)
	}
}
