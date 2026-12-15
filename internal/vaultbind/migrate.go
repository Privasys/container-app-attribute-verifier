// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

// GroupRecord names the vault group that held the verifier's keys at its
// last good start, kept on the volume. The host can see and change it: it
// only says where to look. Dial still checks every member's build against
// the compiled list and its quote with the attestation server, and a carry
// only ever fills anchors the active group does not hold yet.
type GroupRecord struct {
	ID        string   `json:"id"`
	MRENCLAVE string   `json:"mrenclave"`
	Endpoints []string `json:"endpoints"`
}

// ParseGroupRecord reads a record; nil data is no record.
func ParseGroupRecord(data []byte) (*GroupRecord, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var r GroupRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("vaultbind: group record: %w", err)
	}
	if r.ID == "" || r.MRENCLAVE == "" || len(r.Endpoints) < 2 {
		return nil, errors.New("vaultbind: group record incomplete")
	}
	return &r, nil
}

func recordOf(g Grant) GroupRecord {
	return GroupRecord{ID: g.Constellation.ID, MRENCLAVE: strings.ToLower(g.Constellation.MRENCLAVE),
		Endpoints: append([]string(nil), g.Constellation.Endpoints...)}
}

// ErrCarry means the active group is a new one and the verifier's anchors
// could not (yet) be carried to it from the group that held them. Issuance
// stays off; the old group must stay up.
var ErrCarry = errors.New("vaultbind: anchors not carried to the new group")

// carryProbe is a fixed message both groups' F5 keys must Mac alike: the
// carried F5 key is the same key, not a new one.
var carryProbe = []byte("privasys-av-carry-check/v1")

// sameF5 checks that the old and new groups' F5 keys are one key, each
// asked through its agreeing members.
func sameF5(oldMac, newMac keys.Mac) error {
	a, err := oldMac(carryProbe)
	if err != nil {
		return fmt.Errorf("%w: F5 key on the old group: %v", ErrCarry, err)
	}
	b, err := newMac(carryProbe)
	if err != nil {
		return fmt.Errorf("%w: F5 key on the new group: %v", ErrCarry, err)
	}
	if len(a) == 0 || !bytes.Equal(a, b) {
		return fmt.Errorf("%w: the new group's F5 key is not the old group's", ErrCarry)
	}
	return nil
}

// carryAnchor brings one anchor's state from the old group onto the new
// one, where it was created at version 0 (now or by an earlier attempt). It
// converges: a new group already at the old state is done, one behind is
// repaired, one ahead or diverged is refused.
func carryAnchor(ctx context.Context, from, to *vault.AnchorQuorum, handle string) (vault.AnchorState, error) {
	v, h, _, err := from.Load(ctx, handle)
	if err != nil {
		return vault.AnchorState{}, fmt.Errorf("%w: %s on the old group: %v", ErrCarry, handle, err)
	}
	nv, nh, _, err := to.Load(ctx, handle)
	if err != nil {
		return vault.AnchorState{}, fmt.Errorf("%w: %s on the new group: %v", ErrCarry, handle, err)
	}
	switch {
	case nv == v && nh == h:
		return vault.AnchorState{Version: v, Hash: h}, nil
	case nv > v:
		return vault.AnchorState{}, fmt.Errorf("%w: %s is at %d on the new group, ahead of the old group's %d", ErrCarry, handle, nv, v)
	case nv == v:
		return vault.AnchorState{}, fmt.Errorf("%w: %s differs between the groups at version %d", ErrCarry, handle, v)
	}
	s, err := vault.MigrateAnchor(ctx, from, to, handle)
	if err != nil {
		return vault.AnchorState{}, fmt.Errorf("%w: %s: %v", ErrCarry, handle, err)
	}
	return s, nil
}
