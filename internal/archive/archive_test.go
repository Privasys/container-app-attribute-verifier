// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package archive

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-attribute-verifier/internal/envelope"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

func pair(t *testing.T) *keys.Pair {
	p, err := keys.DerivePair(func(m []byte) ([]byte, error) {
		h := hmac.New(sha256.New, bytes.Repeat([]byte{0x0b}, 32))
		h.Write(m)
		return h.Sum(nil), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func() error { return nil }
	p.ES256.Gate, p.MLDSA.Gate = open, open
	return p
}

// After the cut-off the archive seals records and its version entry with
// the pair, under its own label and tree types: a record cannot be opened
// as a version entry, and neither as anything else.
func TestArchiveSealsWithThePair(t *testing.T) {
	old, err := keys.LoadSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old.Gate = func() error { return http.ErrNotSupported } // retired: must not be used
	p := pair(t)
	a, err := Open(ledger.NewMemBackend(), [32]byte{}, old, "sha256:test", http.DefaultClient, nil, time.Now,
		WithPair(p.EnvelopeSigners(), p.ES256.Kid))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := a.Sign(&Record{Source: "google", Kid: "g1"})
	if err != nil {
		t.Fatal(err)
	}
	env, ok := signed.(*envelope.Envelope)
	if !ok {
		t.Fatalf("a record signed after the cut-off is %T, not an envelope", signed)
	}
	recPin, _ := envelope.NewPin(RecordLabel, TreeRecord, p.EnvelopeKeys()...)
	body, err := envelope.Open(recPin, env)
	if err != nil {
		t.Fatal(err)
	}
	var sr signedRecord
	if err := json.Unmarshal(body, &sr); err != nil || sr.Kid != "g1" || sr.Measurement != "sha256:test" {
		t.Fatalf("record body: %s", body)
	}
	verPin, _ := envelope.NewPin(VersionLabel, TreeVersion, p.EnvelopeKeys()...)
	if _, err := envelope.Open(verPin, env); err == nil {
		t.Fatal("a record opened as a version entry")
	}
	// The tree field is not signed: rewriting it must still not make a record
	// open as a version entry, because the kinds have different labels.
	forged := *env
	forged.Tree = TreeVersion
	if _, err := envelope.Open(verPin, &forged); err == nil {
		t.Fatal("a record with its tree rewritten opened as a version entry")
	}
	otherPin, _ := envelope.NewPin("privasys-verifier-ledger-root-sig-v1", TreeRecord, p.EnvelopeKeys()...)
	if _, err := envelope.Open(otherPin, env); err == nil {
		t.Fatal("a record opened under another label")
	}

	vs, err := a.Versions()
	if err != nil || len(vs) != 1 || vs[0].Kid != p.ES256.Kid {
		t.Fatalf("versions: %+v %v", vs, err)
	}
	var venv envelope.Envelope
	if err := json.Unmarshal([]byte(vs[0].Sig), &venv); err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.Open(verPin, &venv); err != nil {
		t.Fatalf("version entry: %v", err)
	}
	vforged := venv
	vforged.Tree = TreeRecord
	if _, err := envelope.Open(recPin, &vforged); err == nil {
		t.Fatal("a version entry with its tree rewritten opened as a record")
	}
}

// A reader accepts each format only in its own era.
func TestVerifySignedFormatAndEra(t *testing.T) {
	old, err := keys.LoadSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := pair(t)
	pre, err := Open(ledger.NewMemBackend(), [32]byte{}, old, "sha256:old", http.DefaultClient, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	post, err := Open(ledger.NewMemBackend(), [32]byte{}, old, "sha256:new", http.DefaultClient, nil, time.Now,
		WithPair(p.EnvelopeSigners(), p.ES256.Kid))
	if err != nil {
		t.Fatal(err)
	}
	rec := &Record{Source: "google", Kid: "g1"}
	compact, _ := pre.Sign(rec)
	sealed, _ := post.Sign(rec)
	cRaw, _ := json.Marshal(compact)
	sRaw, _ := json.Marshal(sealed)
	recPin, _ := envelope.NewPin(RecordLabel, TreeRecord, p.EnvelopeKeys()...)
	verPin, _ := envelope.NewPin(VersionLabel, TreeVersion, p.EnvelopeKeys()...)
	oldPub := &old.Key.PublicKey

	if r, err := VerifySigned(cRaw, old.Kid, oldPub, recPin); err != nil || r.Kid != "g1" {
		t.Fatalf("compact under the retired key: %v", err)
	}
	if r, err := VerifySigned(sRaw, old.Kid, oldPub, recPin); err != nil || r.Kid != "g1" {
		t.Fatalf("sealed under the pair: %v", err)
	}
	// A compact record signed by the pair's ES256 half is not of its era.
	pairCompact, _ := p.ES256.Sign(RecordTyp, map[string]any{"source": "google", "kid": "g1"})
	pcRaw, _ := json.Marshal(pairCompact)
	if _, err := VerifySigned(pcRaw, old.Kid, oldPub, recPin); err == nil {
		t.Fatal("a compact record under a pair key accepted")
	}
	if _, err := VerifySigned(cRaw, "", nil, recPin); err == nil {
		t.Fatal("a compact record accepted with no retired key")
	}
	if _, err := VerifySigned(sRaw, old.Kid, oldPub, verPin); err == nil {
		t.Fatal("a sealed record checked under the version pin accepted")
	}
	vs, _ := post.Versions()
	if _, err := VerifySigned(json.RawMessage(vs[0].Sig), old.Kid, oldPub, recPin); err == nil {
		t.Fatal("a version entry accepted as a record")
	}
	for _, bad := range []string{``, `42`, `[]`, `"a.b.c"`} {
		if _, err := VerifySigned(json.RawMessage(bad), old.Kid, oldPub, recPin); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
