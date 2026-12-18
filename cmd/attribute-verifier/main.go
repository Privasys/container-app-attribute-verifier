// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// The Privasys Attribute Verifier: checks the raw material behind a wallet
// attribute (a provider's signed ID token, a mail code, a card check)
// against trust anchors it holds, and signs a proof. It keeps nothing
// about people.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	pebblebackend "github.com/Privasys/immutable-ledger/backend/pebble"

	"github.com/Privasys/container-app-attribute-verifier/internal/archive"
	"github.com/Privasys/container-app-attribute-verifier/internal/f5"
	"github.com/Privasys/container-app-attribute-verifier/internal/ivkey"
	"github.com/Privasys/container-app-attribute-verifier/internal/ivpins"
	"github.com/Privasys/container-app-attribute-verifier/internal/keyattest"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/platform"
	"github.com/Privasys/container-app-attribute-verifier/internal/release"
	"github.com/Privasys/container-app-attribute-verifier/internal/server"
	"github.com/Privasys/container-app-attribute-verifier/internal/sources"
)

var version = "dev"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT environment variable is required")
	}
	dataDir := dataDirFor(os.Getenv, keys.DevKeys)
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
	// Before the cut-off the mail-code key is a secret on the volume; after
	// it, it is derived from the vault key below and never written here.
	var mailKey [32]byte
	if !release.CutOff {
		if mailKey, err = keys.Secret32(dataDir, "mail_code_key"); err != nil {
			log.Fatalf("mail key: %v", err)
		}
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
		pair        *keys.Pair
		mac         keys.Mac
		tokenSigner *keys.Signer
		ivKeys      sources.IVRKeys
		vaultKey    *server.VaultKeyStatus
	)
	if release.CutOff {
		// After the cut-off the derived pair owns 5.4.3 and 5.4.4; the old
		// key only verifies (the 409 check). Derivation needs this
		// container's own leaf, so it waits for the manager rather than
		// exiting: the runtime does not restart a dead process.
		vr := bootVault(dataDir, port, mgr)
		mac = vr.Mac
		vaultKey = &server.VaultKeyStatus{Handle: vr.Handle, PolicyDigests: vr.PolicyDigests}
		pair, keyAtt = bootPair(mac, mgr)
		f5.Retire(signer)
		// Challenges and mail-code tokens are issued and checked only by
		// this verifier: their own keys, derived from the vault key like the
		// pair (never on the volume, never published, no gate), so retiring
		// the old key does not stop every check and a host that reads the
		// volume cannot mint them.
		if tokenSigner, err = keys.DeriveTokenSigner(mac); err != nil {
			log.Fatalf("token key: %v", err)
		}
		if mailKey, err = keys.DeriveMailKey(mac); err != nil {
			log.Fatalf("mail key: %v", err)
		}
		// No stale secret stays on the volume: the volume-held token and
		// mail-code keys of earlier builds are removed (Security, F5 draft 8).
		for _, stale := range []string{"token_key", "mail_code_key"} {
			if err := os.RemoveAll(filepath.Join(dataDir, stale)); err != nil {
				log.Printf("attribute-verifier: ALERT: removing the stale %s: %v", stale, err)
			}
		}
		// Identity verifiers' receipt keys: dialled over RA-TLS through the
		// manager's egress, only those on the compiled list, their quotes
		// confirmed with the vault connections' attestation-server bearer.
		ivKeys = &ivkey.Source{Pins: ivpins.Accepted(), Now: time.Now,
			Dial: ivkey.RATLS{Connect: newEgress().ConnectCompat, Tokens: vr.Tokens}}
		log.Printf("attribute-verifier: %d identity verifier(s) pinned (%s)", len(ivpins.Accepted()), ivpins.List)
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
			return wireIssuance(s, issuer, pair, mac, google)
		}
	}

	manifest, _ := os.ReadFile(env("ATTRIBUTE_VERIFIER_MANIFEST", "/privasys.json"))
	server.Version = version
	srv, err := server.New(server.Options{
		WireIssuance: wire,
		DataDir:      dataDir, Measurement: measurement, Issuer: os.Getenv("ATTRIBUTE_VERIFIER_ISSUER"),
		Signer: signer, TokenSigner: tokenSigner, Pair: pair, Archive: arch, Manager: mgr, KeyAttestation: keyAtt, MailKey: mailKey, Client: client,
		Manifest: manifest, Now: time.Now, IVKeys: ivKeys, VaultKey: vaultKey,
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

// bootPair derives the key pair from the vault-held derivation key,
// retrying until this container's leaf is available.
func bootPair(mac keys.Mac, mgr *platform.Manager) (*keys.Pair, *platform.KeyAttestation) {
	wait := 5 * time.Second
	for {
		p, att, err := f5.Pair(mac, mgr, platform.OnPlatform(os.Getenv), keys.DevKeys)
		if err == nil {
			log.Printf("attribute-verifier: derived pair es256=%s mldsa=%s", p.ES256.Kid, p.MLDSA.Kid)
			return p, att
		}
		log.Printf("attribute-verifier: key pair not derived yet, retrying in %s: %v", wait, err)
		time.Sleep(wait)
		if wait < 5*time.Minute {
			wait *= 2
		}
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// wireIssuance builds issuance after the cut-off and turns its routes on.
// The verifier keeps no state apart from its keys (F5 decision 18).
// Without a configured issuer origin, the routes stay 503.
func wireIssuance(srv *server.Server, issuer string, pair *keys.Pair, mac keys.Mac, google *keyattest.GoogleStatus) (*server.Issuance, error) {
	return f5.Build(f5.Deps{
		Issuer: issuer, Dev: keys.DevKeys, Mac: mac, Pair: pair,
		WalletKeys: srv.WalletProviderKeys, Revoked: google,
	})
}
