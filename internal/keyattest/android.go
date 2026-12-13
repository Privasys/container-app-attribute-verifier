// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package keyattest checks that a holder key presented for a credential is
// hardware-held (F5 section 3): Android key attestation chained to Google's
// roots, or privasys.id's statement over an iOS App Attest assertion.
// Unlike privasys.id's WIA check, which has a lenient mode, these checks are
// strict always: there is no mode to turn them off.
package keyattest

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
)

// Google's hardware attestation roots, as published at
// https://android.googleapis.com/attestation/root on 2026-12-13: the RSA
// root (2022) and Key Attestation CA1 (P-384, 2025).
var (
	//go:embed google-root-rsa-2022.pem
	googleRootRSA []byte
	//go:embed google-root-ec-2025.pem
	googleRootEC []byte
)

// GoogleRoots returns a pool holding Google's attestation roots.
func GoogleRoots() *x509.CertPool {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(googleRootRSA) || !p.AppendCertsFromPEM(googleRootEC) {
		panic("keyattest: embedded Google roots do not parse")
	}
	return p
}

// The wallet's identity in an attestation: the package name and the SHA-256
// of its signing certificate (the Play app signing key, as published in
// privasys.id's assetlinks.json).
const WalletPackage = "org.privasys.wallet"

var WalletSigningDigest = mustHex("5EE508E504E1F256C521BEB8E4170D1A13CC9A3311DF256072D33AE5EACD9F64")

// MaxAuthTimeout is the longest user-authentication validity a holder key
// may have (F5 section 3: 30 seconds per holder key).
const MaxAuthTimeout = 30

var oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

// KeyMint security levels.
const (
	levelSoftware   = 0
	levelTEE        = 1
	levelStrongBox  = 2
	bootVerified    = 0
	bootSelfSigned  = 1
	tagNoAuth       = 503
	tagUserAuthType = 504
	tagAuthTimeout  = 505
	tagRootOfTrust  = 704
	tagAppID        = 709
)

// Revocations says whether a certificate serial (lowercase hex) is revoked
// in Google's attestation status list. It errs when it cannot answer, for
// instance when its copy of the list is too old: the check then fails.
type Revocations interface {
	Revoked(serialHex string) (bool, error)
}

// Android checks Android key attestation chains.
type Android struct {
	Roots   *x509.CertPool
	Package string
	Digests [][]byte
	Revoked Revocations
	Now     func() time.Time
	// CustomOS lists the verified boot keys of custom operating systems
	// accepted on a locked bootloader (see custom_os.go). Empty accepts
	// only the maker's own verified software.
	CustomOS [][]byte
}

type keyDescription struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeyMintVersion           int
	KeyMintSecurityLevel     asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	HardwareEnforced         asn1.RawValue
}

type rootOfTrust struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState asn1.Enumerated
	Rest              asn1.RawValue `asn1:"optional"`
}

type appID struct {
	Packages []packageInfo `asn1:"set"`
	Digests  [][]byte      `asn1:"set"`
}

type packageInfo struct {
	Name    []byte
	Version int64
}

// Check verifies one chain (base64 DER, leaf first) for key and c_nonce.
func (a *Android) Check(key oid4vci.HolderKey, nonce string, chainB64 []string) error {
	if a.Roots == nil || a.Revoked == nil || a.Package == "" || len(a.Digests) == 0 {
		return errors.New("android: the checker is not configured")
	}
	if len(chainB64) < 2 || len(chainB64) > 10 {
		return errors.New("android: a chain needs the leaf and at least one issuer")
	}
	certs := make([]*x509.Certificate, len(chainB64))
	for i, b := range chainB64 {
		der, err := base64.StdEncoding.DecodeString(b)
		if err != nil {
			return fmt.Errorf("android: certificate %d is not base64", i)
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return fmt.Errorf("android: certificate %d: %w", i, err)
		}
	}
	leaf := certs[0]

	// The chain must end at one of Google's roots.
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: a.Roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, CurrentTime: now})
	if err != nil {
		return fmt.Errorf("android: the chain does not reach Google's roots: %w", err)
	}
	// No certificate on the path may be revoked by Google.
	for _, c := range chains[0] {
		r, err := a.Revoked.Revoked(c.SerialNumber.Text(16))
		if err != nil {
			return fmt.Errorf("android: revocation status unknown: %w", err)
		}
		if r {
			return errors.New("android: a certificate in the chain is revoked")
		}
	}

	// The attested key must be exactly the holder key.
	pub, err := key.JWK.Public()
	if err != nil {
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if !bytes.Equal(spki, leaf.RawSubjectPublicKeyInfo) {
		return errors.New("android: the attested key is not the holder key")
	}

	var kd *keyDescription
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidKeyDescription) {
			if kd != nil {
				return errors.New("android: two key descriptions")
			}
			kd = new(keyDescription)
			if rest, err := asn1.Unmarshal(ext.Value, kd); err != nil || len(rest) != 0 {
				return errors.New("android: the key description does not parse")
			}
		}
	}
	if kd == nil {
		return errors.New("android: the leaf has no key description")
	}
	ch := sha256.Sum256([]byte(nonce))
	if !bytes.Equal(kd.AttestationChallenge, ch[:]) {
		return errors.New("android: the attestation challenge is not SHA-256(c_nonce)")
	}
	if kd.AttestationSecurityLevel < levelTEE || kd.KeyMintSecurityLevel < levelTEE ||
		kd.AttestationSecurityLevel > levelStrongBox || kd.KeyMintSecurityLevel > levelStrongBox {
		return errors.New("android: the key is not hardware-backed")
	}

	hw, err := authList(kd.HardwareEnforced)
	if err != nil {
		return err
	}
	sw, err := authList(kd.SoftwareEnforced)
	if err != nil {
		return err
	}

	// User presence, enforced by the hardware: no noAuthRequired, some
	// authenticator type, and a validity of at most 30 seconds.
	if _, ok := hw[tagNoAuth]; ok {
		return errors.New("android: the key needs no user authentication")
	}
	var authType, timeout int64
	if v, ok := hw[tagUserAuthType]; !ok || unmarshalInt(v, &authType) != nil || authType == 0 {
		return errors.New("android: the key has no hardware-enforced user authentication")
	}
	if v, ok := hw[tagAuthTimeout]; !ok || unmarshalInt(v, &timeout) != nil || timeout <= 0 || timeout > MaxAuthTimeout {
		return fmt.Errorf("android: the key's authentication validity must be 1 to %d seconds", MaxAuthTimeout)
	}

	// A locked bootloader running verified software: the maker's own, or a
	// custom OS whose verified boot key is on the accepted list.
	rv, ok := hw[tagRootOfTrust]
	if !ok {
		return errors.New("android: no hardware root of trust")
	}
	var rot rootOfTrust
	if _, err := asn1.Unmarshal(rv, &rot); err != nil {
		return errors.New("android: the root of trust does not parse")
	}
	if !rot.DeviceLocked {
		return errors.New("android: the bootloader is unlocked")
	}
	switch rot.VerifiedBootState {
	case bootVerified:
	case bootSelfSigned:
		if !a.customOS(rot.VerifiedBootKey) {
			return errors.New("android: the custom OS is not on the accepted list")
		}
	default:
		return errors.New("android: the device is not running verified software")
	}

	// The key belongs to our wallet, signed with our key. The application
	// id is in the software-enforced list, which the hardware still signs.
	av, ok := sw[tagAppID]
	if !ok {
		return errors.New("android: no application id")
	}
	var octets []byte
	if _, err := asn1.Unmarshal(av, &octets); err != nil {
		return errors.New("android: the application id does not parse")
	}
	var id appID
	if rest, err := asn1.Unmarshal(octets, &id); err != nil || len(rest) != 0 {
		return errors.New("android: the application id does not parse")
	}
	if len(id.Packages) != 1 || string(id.Packages[0].Name) != a.Package {
		return errors.New("android: the key belongs to another app")
	}
	if len(id.Digests) != 1 || !anyEqual(id.Digests[0], a.Digests) {
		return errors.New("android: the app is not signed with the wallet's key")
	}
	return nil
}

// authList splits an AuthorizationList into its explicitly tagged
// elements, keyed by tag; each value is the element's inner DER. A tag that
// appears twice is refused.
func authList(raw asn1.RawValue) (map[int][]byte, error) {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
		return nil, errors.New("android: an authorization list is not a sequence")
	}
	out := map[int][]byte{}
	rest := raw.Bytes
	for len(rest) > 0 {
		var el asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &el)
		if err != nil || el.Class != asn1.ClassContextSpecific || !el.IsCompound {
			return nil, errors.New("android: an authorization list element does not parse")
		}
		if _, dup := out[el.Tag]; dup {
			return nil, fmt.Errorf("android: tag %d appears twice", el.Tag)
		}
		out[el.Tag] = el.Bytes
	}
	return out, nil
}

func unmarshalInt(der []byte, v *int64) error {
	rest, err := asn1.Unmarshal(der, v)
	if err == nil && len(rest) != 0 {
		return errors.New("trailing data")
	}
	return err
}

func anyEqual(d []byte, set [][]byte) bool {
	for _, s := range set {
		if bytes.Equal(d, s) {
			return true
		}
	}
	return false
}

func (a *Android) customOS(bootKey []byte) bool {
	if len(bootKey) != sha256.Size {
		return false
	}
	for _, k := range a.CustomOS {
		if bytes.Equal(k, bootKey) {
			return true
		}
	}
	return false
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
