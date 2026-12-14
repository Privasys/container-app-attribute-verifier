// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build devkeys

package keys

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"strings"
)

// DevKeys reports that this binary was built with the dev-keys tag: only
// images released under a -dev tag are, and their measurement differs from
// every production image.
const DevKeys = true

// devAppIDs are the dev Attribute Verifier apps this build may run as. A
// -dev image deployed under any other app (production above all) refuses to
// start before it touches the volume.
var devAppIDs = []string{
	"304e0fe6-2f80-473a-a8c7-68916de8db65", // privasys-attribute-verifier, dev
}

// oidWorkloadAppID is the runtime's app id extension (raw 16-byte UUID).
var oidWorkloadAppID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 4, 1}

// checkDevApp reads the app id from this container's own attested leaf and
// requires it to be one of devAppIDs.
func checkDevApp(leafDER []byte) error {
	cert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return errors.New("keys: the identity leaf does not parse")
	}
	var appID []byte
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidWorkloadAppID) {
			appID = e.Value
		}
	}
	if len(appID) != 16 {
		return errors.New("keys: the identity leaf carries no app id")
	}
	for _, id := range devAppIDs {
		want, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
		if err == nil && bytes.Equal(want, appID) {
			return nil
		}
	}
	return errors.New("keys: a dev-keys build is running as an app that is not a dev verifier; refusing to start")
}

// LocalMac stands in for the vault on the dev verifier until its F5 vault
// key exists: HMAC-SHA256 under a 32-byte secret on the sealed volume. It
// first requires this container's own leaf (leafDER) to name a dev app. A
// lost dev volume starts empty (F5 decision 4). Dev keys are never pinned
// on privasys.id production or in any SDK default.
func LocalMac(dir string, leafDER []byte) (Mac, error) {
	if err := checkDevApp(leafDER); err != nil {
		return nil, err
	}
	secret, err := Secret32(dir, "dev_derive_key")
	if err != nil {
		return nil, err
	}
	return func(msg []byte) ([]byte, error) {
		m := hmac.New(sha256.New, secret[:])
		m.Write(msg)
		return m.Sum(nil), nil
	}, nil
}

// CheckBuildApp refuses a dev-keys binary running as any app other than the
// dev verifiers, whatever its key source.
func CheckBuildApp(leafDER []byte) error { return checkDevApp(leafDER) }
