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
	"log"
	"strings"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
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

// Carried is what one anchor's carry did, for the log Vaults reads before
// retiring the old group.
type Carried struct {
	Handle string
	// Version is the state carried; the old group is sealed at Version+1.
	Version uint64
}

// carryAnchor brings one anchor from the old group onto the new one, where
// it was created at version 0 (now or by an earlier attempt), then seals it
// on the old group: Advance (v, h) to (v+1, anchor.Moved) on W members, so
// with R + W > N every later read of the old group sees the seal and no
// carry can ever take state from it again. The new group is written and
// read back first, so a stop between the two leaves the old group unsealed
// and the next attempt converges. The one sealed state accepted is the
// verifier's own interrupted seal: old at (u, Moved) with the new group at
// exactly (u-1, h) with u-1 > 0, which is sealed again (the vault
// accepts only from (u-1, h), or answers that it is already there).
func carryAnchor(ctx context.Context, from, to *vault.AnchorQuorum, handle string) (Carried, error) {
	v, h, _, err := from.Load(ctx, handle)
	if err != nil {
		return Carried{}, fmt.Errorf("%w: %s on the old group: %v", ErrCarry, handle, err)
	}
	nv, nh, _, err := to.Load(ctx, handle)
	if err != nil {
		return Carried{}, fmt.Errorf("%w: %s on the new group: %v", ErrCarry, handle, err)
	}
	if nh == anchor.Moved {
		return Carried{}, fmt.Errorf("%w: %s is sealed on the new group", ErrCarry, handle)
	}
	if h == anchor.Moved {
		if v < 2 || nv != v-1 {
			return Carried{}, fmt.Errorf("%w: %s was already carried away from the old group (sealed at %d); the new group is at %d", ErrCarry, handle, v, nv)
		}
		if err := seal(ctx, from, handle, nv, nh); err != nil {
			return Carried{}, err
		}
		return Carried{Handle: handle, Version: nv}, nil
	}
	switch {
	case nv == v && nh == h:
	case nv > v:
		return Carried{}, fmt.Errorf("%w: %s is at %d on the new group, ahead of the old group's %d", ErrCarry, handle, nv, v)
	case nv == v:
		return Carried{}, fmt.Errorf("%w: %s differs between the groups at version %d", ErrCarry, handle, v)
	default:
		if _, err := vault.MigrateAnchor(ctx, from, to, handle); err != nil {
			return Carried{}, fmt.Errorf("%w: %s: %v", ErrCarry, handle, err)
		}
		rv, rh, _, err := to.Load(ctx, handle)
		if err != nil || rv != v || rh != h {
			return Carried{}, fmt.Errorf("%w: %s did not read back on the new group at %d (%v)", ErrCarry, handle, v, err)
		}
	}
	// An anchor never advanced (version 0) is sealed too: an unsealed
	// version 0 on an old group would let a later carry restart a newer
	// state. A stop between this seal and the record leaves old (1, Moved)
	// beside new 0, which is refused like a stale group: a known limit,
	// cleared by the owner (see the runbook).
	if err := seal(ctx, from, handle, v, h); err != nil {
		return Carried{}, err
	}
	return Carried{Handle: handle, Version: v}, nil
}

// seal advances the old group's anchor from (v, h) to (v+1, Moved).
func seal(ctx context.Context, from *vault.AnchorQuorum, handle string, v uint64, h [32]byte) error {
	if err := from.Advance(ctx, handle, v, h, anchor.Moved); err != nil {
		return fmt.Errorf("%w: sealing %s on the old group at %d: %v", ErrCarry, handle, v+1, err)
	}
	log.Printf("vaultbind: %s sealed on the old group, %d -> %d", handle, v, v+1)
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
