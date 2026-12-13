// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// The Privasys Attribute Verifier: checks the raw material behind a wallet
// attribute (a provider's signed ID token, a mail code, a card check)
// against trust anchors it holds, and signs a proof. It keeps nothing
// about people.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	pebblebackend "github.com/Privasys/immutable-ledger/backend/pebble"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/archive"
	"github.com/Privasys/container-app-attribute-verifier/internal/f5"
	"github.com/Privasys/container-app-attribute-verifier/internal/keyattest"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/platform"
	"github.com/Privasys/container-app-attribute-verifier/internal/release"
	"github.com/Privasys/container-app-attribute-verifier/internal/server"
)

var version = "dev"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT environment variable is required")
	}
	dataDir := env("ATTRIBUTE_VERIFIER_DATA_DIR", "/data")
	// The image digest the platform attests at OID 3.2, injected by the
	// launcher: stamped into every proof so a reader can tell which audited
	// build made it.
	measurement := env("PRIVASYS_IMAGE_DIGEST", "unbound")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("data dir: %v", err)
	}

	signer, err := keys.LoadSigner(dataDir)
	if err != nil {
		log.Fatalf("signing key: %v", err)
	}
	ck, err := keys.Secret32(dataDir, "ledger_ck")
	if err != nil {
		log.Fatalf("ledger key: %v", err)
	}
	mailKey, err := keys.Secret32(dataDir, "mail_code_key")
	if err != nil {
		log.Fatalf("mail key: %v", err)
	}
	mgr := platform.NewManager(env("PRIVASYS_MANAGER_URL", "http://127.0.0.1:9443"),
		os.Getenv("PRIVASYS_CONTAINER_NAME"), os.Getenv("PRIVASYS_CONTAINER_TOKEN"))
	// Fail closed: the key signs nothing, from here on and including the
	// ledger opened below, until its digest is in the attested leaf.
	spki, err := signer.SPKISHA256()
	if err != nil {
		log.Fatalf("signing key: %v", err)
	}
	keyAtt := platform.NewKeyAttestation(mgr, spki, platform.OnPlatform(os.Getenv))
	signer.Gate = keyAtt.Require
	var (
		pair *keys.Pair
		mac  keys.Mac
	)
	if release.CutOff {
		// After the cut-off the derived pair owns 5.4.3 and 5.4.4; the old
		// key only verifies (the 409 check). Derivation needs this
		// container's own leaf, so it waits for the manager rather than
		// exiting: the runtime does not restart a dead process.
		pair, keyAtt, mac = bootPair(dataDir, mgr)
		f5.Retire(signer)
	}

	backend, err := pebblebackend.Open(filepath.Join(dataDir, "key-ledger"), nil)
	if err != nil {
		log.Fatalf("key ledger: %v", err)
	}
	defer backend.Close()
	client := &http.Client{Timeout: 20 * time.Second}
	var pub archive.Publisher
	if mgr != nil {
		pub = mgr
	}
	// Open writes this build's version record, which needs a signature. If
	// the key is not attested yet the record is deferred, the verifier still
	// starts (signing routes answer 503), and it is written on the first
	// successful publish. The runtime does not restart a dead process, so
	// stopping here would leave the verifier down until a redeploy.
	var archOpts []archive.Option
	if pair != nil {
		archOpts = append(archOpts, archive.WithPair(pair.EnvelopeSigners(), pair.ES256.Kid))
	}
	arch, err := archive.Open(backend, ck, signer, measurement, client, pub, time.Now, archOpts...)
	if err != nil {
		log.Fatalf("key ledger: %v", err)
	}
	keyAtt.OnAttested(func() {
		if err := arch.RecordVersion(); err != nil {
			log.Printf("attribute-verifier: version record after attestation: %v", err)
			return
		}
		log.Printf("attribute-verifier: signing key attested; version record written")
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// After the cut-off, issuance starts once the attested configuration
	// names the issuer (at start-up from the persisted configuration, or at
	// the configure call that sets it), never from the environment.
	var wire func(*server.Server, string) (*server.Issuance, error)
	if pair != nil {
		alert := func(e error) { log.Printf("attribute-verifier: ALERT: %v", e) }
		google := &keyattest.GoogleStatus{Client: client}
		go google.Run(ctx, time.Hour, alert)
		wire = func(s *server.Server, issuer string) (*server.Issuance, error) {
			return wireIssuance(s, dataDir, issuer, pair, mac, google, alert)
		}
	}

	manifest, _ := os.ReadFile(env("ATTRIBUTE_VERIFIER_MANIFEST", "/privasys.json"))
	server.Version = version
	srv, err := server.New(server.Options{
		WireIssuance: wire,
		DataDir:      dataDir, Measurement: measurement, Issuer: os.Getenv("ATTRIBUTE_VERIFIER_ISSUER"),
		Signer: signer, Pair: pair, Archive: arch, Manager: mgr, KeyAttestation: keyAtt, MailKey: mailKey, Client: client,
		Manifest: manifest, Now: time.Now,
		// Enforced in the measured image. There is deliberately no owner
		// environment channel on the platform, so a deployed verifier
		// cannot be quietly opened to non-wallet callers.
		RequireWIA: env("ATTRIBUTE_VERIFIER_REQUIRE_WIA", "true") == "true",
	})
	if err != nil {
		log.Fatalf("server: %v", err)
	}

	srv.Resume(ctx)
	go arch.Run(ctx, time.Hour)

	hs := &http.Server{Addr: ":" + port, Handler: srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Printf("attribute-verifier %s listening on :%s (kid=%s, configured=%v)", version, port, signer.Kid, srv.Configured())
	if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// bootPair derives the key pair, retrying until this container's leaf is
// available and the key source answers. Until the vault key exists only a
// dev build has a key source (keys.LocalMac, which refuses outside the dev
// app); a production build stays here, unable to sign, which is the point.
func bootPair(dataDir string, mgr *platform.Manager) (*keys.Pair, *platform.KeyAttestation, keys.Mac) {
	wait := 5 * time.Second
	for {
		p, att, mac, err := derivePair(dataDir, mgr)
		if err == nil {
			log.Printf("attribute-verifier: derived pair es256=%s mldsa=%s", p.ES256.Kid, p.MLDSA.Kid)
			return p, att, mac
		}
		log.Printf("attribute-verifier: key pair not derived yet, retrying in %s: %v", wait, err)
		time.Sleep(wait)
		if wait < 5*time.Minute {
			wait *= 2
		}
	}
}

func derivePair(dataDir string, mgr *platform.Manager) (*keys.Pair, *platform.KeyAttestation, keys.Mac, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	leafB64, _, _, err := mgr.AppIdentity(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	leaf, err := base64.StdEncoding.DecodeString(leafB64)
	if err != nil {
		return nil, nil, nil, err
	}
	mac, err := keys.LocalMac(dataDir, leaf)
	if err != nil {
		return nil, nil, nil, err
	}
	p, att, err := f5.Pair(mac, mgr, platform.OnPlatform(os.Getenv), keys.DevKeys)
	return p, att, mac, err
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// wireIssuance builds issuance after the cut-off and turns its routes on.
// Until the vault anchor exists only a dev build has an anchor
// (anchor.Local); without one, or without a configured issuer origin, the
// routes stay 503.
func wireIssuance(srv *server.Server, dataDir, issuer string, pair *keys.Pair, mac keys.Mac, google *keyattest.GoogleStatus, alert func(error)) (*server.Issuance, error) {
	anch, blobs, err := anchor.Local(filepath.Join(dataDir, "f5"))
	if err != nil {
		return nil, fmt.Errorf("no anchor: %w", err)
	}
	id, err := keys.Secret32(dataDir, "f5_instance_id")
	if err != nil {
		return nil, fmt.Errorf("instance id: %w", err)
	}
	return f5.Build(f5.Deps{
		Issuer: issuer, Instance: hex.EncodeToString(id[:8]), Dev: keys.DevKeys, DataDir: dataDir,
		Mac: mac, Pair: pair, Anchor: anch, Blobs: blobs,
		WalletKeys: srv.WalletProviderKeys, Revoked: google, Alert: alert,
	})
}
