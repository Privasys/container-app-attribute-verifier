// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package f5

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/issuance"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keyattest"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
	"github.com/Privasys/container-app-attribute-verifier/internal/receipts"
	"github.com/Privasys/container-app-attribute-verifier/internal/server"
	"github.com/Privasys/container-app-attribute-verifier/internal/statuslist"
)

// VCT is the credential type the verifier issues.
const VCT = "https://vct.privasys.org/verified-attributes/v1"

// Deps is what issuance is built from.
type Deps struct {
	Issuer   string // the verifier's public https origin, the credentials' iss
	Instance string // this instance's stable id: names its log and anchors
	Dev      bool   // a dev build: marks the log id and the status lists
	DataDir  string
	Mac      keys.Mac
	Pair     *keys.Pair
	Anchor   anchor.Anchor
	Blobs    anchor.Blobs
	// WalletKeys returns privasys.id's wallet-provider keys, which also sign
	// the iOS key attestation statements.
	WalletKeys func() []jose.JWK
	// Revoked is Google's attestation status list.
	Revoked keyattest.Revocations
	Alert   func(error)
	Now     func() time.Time
}

// Names derives one instance's log id, anchor names and list base. A dev
// instance's log id carries "/dev/", so it can never be listed among the
// production log ids.
type Names struct {
	LogID, ReceiptsAnchor, StatusAnchor, IssuanceAnchor, StatusBase string
}

func names(issuer, instance string, dev bool) (Names, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return Names{}, errors.New("f5: the issuer must be a bare https origin")
	}
	if instance == "" || strings.ContainsAny(instance, "/\x00\n ") {
		return Names{}, errors.New("f5: bad instance id")
	}
	if !dev && strings.EqualFold(instance, "dev") {
		return Names{}, errors.New("f5: a production instance cannot be named dev")
	}
	scope := instance
	if dev {
		scope = "dev/" + instance
	}
	return Names{
		LogID:          u.Host + "/receipts/" + scope,
		ReceiptsAnchor: "receipts-" + instance,
		StatusAnchor:   "status-" + instance,
		IssuanceAnchor: "issuance-" + instance,
		StatusBase:     issuer + "/status/" + scope,
	}, nil
}

// Build assembles the issuer and the state behind it. Every store is loaded
// against its anchor; any mismatch fails here, closed.
func Build(d Deps) (*server.Issuance, error) {
	if d.Pair == nil || d.Mac == nil || d.Anchor == nil || d.Blobs == nil || d.Revoked == nil || d.WalletKeys == nil {
		return nil, errors.New("f5: incomplete issuance dependencies")
	}
	n, err := names(d.Issuer, d.Instance, d.Dev)
	if err != nil {
		return nil, err
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	store, err := receipts.OpenFileStore(filepath.Join(d.DataDir, n.ReceiptsAnchor))
	if err != nil {
		return nil, err
	}
	rlog, err := receipts.New(n.LogID, store, anchor.ReceiptsAnchor{A: d.Anchor, Name: n.ReceiptsAnchor}, d.Pair.EnvelopeSigners())
	if err != nil {
		return nil, err
	}
	status := &statuslist.Manager{Name: n.StatusAnchor, Base: n.StatusBase, Blobs: d.Blobs, Anch: d.Anchor,
		Log: rlog, Alert: d.Alert, Dev: d.Dev}
	if err := status.Load(); err != nil {
		return nil, err
	}
	ik, err := keys.DeriveIssuanceKey(d.Mac)
	if err != nil {
		return nil, err
	}
	record := &issuance.Record{Name: n.IssuanceAnchor, Blobs: d.Blobs, Anch: d.Anchor, Key: ik, Alert: d.Alert}
	if err := record.Load(); err != nil {
		return nil, err
	}
	nk, err := keys.DeriveNonceKey(d.Mac)
	if err != nil {
		return nil, err
	}
	att := &keyattest.Attestor{
		Android: &keyattest.Android{Roots: keyattest.GoogleRoots(), Package: keyattest.WalletPackage,
			Digests: [][]byte{keyattest.WalletSigningDigest}, Revoked: d.Revoked, Now: now,
			CustomOS: keyattest.CustomOSBootKeys()},
		IOS: &keyattest.IOS{Keys: d.WalletKeys, Now: now, Skew: time.Minute},
	}
	is := &oid4vci.Issuer{Iss: d.Issuer, Vct: VCT, Signers: d.Pair.Signers(), Nonces: &oid4vci.Nonces{Key: nk, Now: now},
		Attest: att, Status: status, Record: record, Log: rlog, Now: now, Skew: time.Minute}
	return &server.Issuance{Issuer: is, Pair: d.Pair.Pinned(), Log: rlog, Status: status,
		StatusSigner: d.Pair.ES256.Raw(), Dev: d.Dev, Close: store.Close}, nil
}
