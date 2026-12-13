// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keyattest

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
)

// Attestor dispatches by shape (F5 section 3): a JSON array is an Android
// chain, a JSON string is privasys.id's iOS statement. It implements
// oid4vci.KeyAttestor.
type Attestor struct {
	Android *Android
	IOS     *IOS
}

func (a *Attestor) Check(key oid4vci.HolderKey, nonce string, att json.RawMessage) error {
	t := bytes.TrimSpace(att)
	if len(t) == 0 {
		return errors.New("no key attestation")
	}
	switch t[0] {
	case '[':
		var chain []string
		if err := json.Unmarshal(t, &chain); err != nil {
			return errors.New("android: the chain is not an array of strings")
		}
		if a.Android == nil {
			return errors.New("android: not supported")
		}
		return a.Android.Check(key, nonce, chain)
	case '"':
		var tok string
		if err := json.Unmarshal(t, &tok); err != nil {
			return errors.New("ios: the statement is not a string")
		}
		if a.IOS == nil {
			return errors.New("ios: not supported")
		}
		return a.IOS.Check(key, nonce, tok)
	}
	return errors.New("a key attestation is an Android chain or an iOS statement")
}

var _ oid4vci.KeyAttestor = (*Attestor)(nil)
