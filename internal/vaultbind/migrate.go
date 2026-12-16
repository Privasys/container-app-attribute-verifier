// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

// GroupRecord names the vault group that held the verifier's keys at its
// last good start, kept on the volume. The host can see and change it: it
// only says where to look. Dial still checks every member's build against
// the compiled list and its quote with the attestation server, and a carry
// only ever fills the F5 key where the active group does not hold it yet,
// with the same key the old group holds.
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

// ErrCarry means the active group is a new one and the verifier's key
// could not (yet) be carried to it from the group that held it. Issuance
// stays off; the old group must stay up.
var ErrCarry = errors.New("vaultbind: the F5 key was not carried to the new group")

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

// exporter is what carrying the F5 key asks of an old member.
type exporter interface {
	ExportKey(ctx context.Context, handle string) ([]byte, error)
}

// agreedExport returns the F5 key material at least need old members
// export identically (compared in constant time). A member that fails is
// skipped; any member exporting other bytes stops the carry.
func agreedExport(ctx context.Context, ms []exporter, handle string, need int) ([]byte, error) {
	var first []byte
	agree := 0
	var errs []error
	for i, m := range ms {
		k, err := m.ExportKey(ctx, handle)
		if err == nil && len(k) != 32 {
			err = fmt.Errorf("%d bytes, want 32", len(k))
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("member %d: %w", i, err))
			continue
		}
		if first == nil {
			first, agree = k, 1
			continue
		}
		if subtle.ConstantTimeCompare(first, k) != 1 {
			return nil, fmt.Errorf("%w: the old group's members hold different F5 keys", ErrCarry)
		}
		agree++
	}
	if agree < need {
		return nil, fmt.Errorf("%w: %d of %d needed old members exported the F5 key: %v", ErrCarry, agree, need, errors.Join(errs...))
	}
	return first, nil
}
