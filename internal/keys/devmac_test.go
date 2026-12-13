// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// leafWithApp makes a self-signed leaf carrying an app id at OID 4.1, as the
// runtime stamps it (raw 16 bytes).
func leafWithApp(t *testing.T, appID string) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "av"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if appID != "" {
		raw, _ := hex.DecodeString(appID)
		tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 4, 1}, Value: raw}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

const (
	devApp  = "304e0fe62f80473aa8c768916de8db65"
	prodApp = "01972fc623434aacbec9de1ba7699ba5"
)

// Without the devkeys tag there is no local key path. With it, the local
// Mac runs only as the dev app, refuses the production app (and a leaf
// without an app id) before touching the volume, and survives a restart.
func TestLocalMacFollowsTheBuild(t *testing.T) {
	dir := t.TempDir()
	mac, err := LocalMac(dir, leafWithApp(t, devApp))
	if !DevKeys {
		if err == nil || mac != nil {
			t.Fatal("a production build has a local key path")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	a, _ := DerivePair(mac)
	mac2, _ := LocalMac(dir, leafWithApp(t, devApp))
	b, _ := DerivePair(mac2)
	if a.ES256.Kid != b.ES256.Kid || a.MLDSA.Kid != b.MLDSA.Kid {
		t.Fatal("the dev pair changed across a restart on the same volume")
	}
	for name, leaf := range map[string][]byte{"production app": leafWithApp(t, prodApp), "no app id": leafWithApp(t, "")} {
		fresh := t.TempDir()
		if _, err := LocalMac(fresh, leaf); err == nil {
			t.Fatalf("%s: a dev-keys build started", name)
		}
		if _, err := os.Stat(filepath.Join(fresh, "dev_derive_key")); !os.IsNotExist(err) {
			t.Fatalf("%s: the volume was touched", name)
		}
	}
}
