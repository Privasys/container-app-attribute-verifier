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

// member stores one policy and canonicalises by the vault's digest of the
// JSON as given, which is enough to compare like with like.
type member struct {
	raw json.RawMessage
	err error
}

func (m member) GetPolicyRaw(context.Context, string) (json.RawMessage, uint32, error) {
	return m.raw, 1, m.err
}

func (m member) CanonicalPolicy(_ context.Context, p json.RawMessage) (json.RawMessage, string, error) {
	d, err := vault.PolicyDigestJSON(p)
	return p, d, err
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
	p.Principals.Tees = []vault.Principal{tee(img), tee(img)}
	bad["this release twice"] = p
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
