// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/platform"
	"github.com/Privasys/container-app-attribute-verifier/internal/vaultbind"
)

// vaultRunTimeout bounds one attempt, an owner's genesis approval included.
const vaultRunTimeout = 15 * time.Minute

// bootVault brings the verifier's vault key up before it serves: the F5
// derivation key, created only on the owner's approval of a genesis. Until
// it is up it serves only /health and the
// owner's /vault/genesis on port, and answers everything else 503. It
// retries until it succeeds: the runtime does not restart a dead process.
func bootVault(dataDir, port string, mgr *platform.Manager) *vaultbind.Ready {
	gate := vaultbind.NewGenesisGate()
	boot := bootServer(port, gate)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = boot.Shutdown(ctx)
	}()
	// The runtime holds every route but configure until the app reports it
	// is configured, which the main server does on resume. A verifier
	// already configured (its configuration is on the volume) reports it
	// here, so the owner can reach /vault/genesis; everything but /health
	// and that route still answers 503 until the keys are up. A verifier
	// never configured stays held, which is the known limit.
	if _, err := os.Stat(filepath.Join(dataDir, "config.json")); err == nil {
		go reportConfigured(mgr)
	}
	egress := newEgress()
	wait := 5 * time.Second
	for {
		ready, err := startVault(dataDir, mgr, egress, gate)
		if err == nil {
			log.Printf("attribute-verifier: vault keys up on %d of %d members", len(ready.Members.Clients), ready.Members.Size)
			return ready
		}
		if errors.Is(err, vaultbind.ErrKeysMissing) || errors.Is(err, vaultbind.ErrPolicy) || errors.Is(err, vaultbind.ErrCarry) {
			log.Printf("attribute-verifier: ALERT: %v", err)
		} else {
			log.Printf("attribute-verifier: vault keys not up yet, retrying in %s: %v", wait, err)
		}
		time.Sleep(wait)
		if wait < 5*time.Minute {
			wait *= 2
		}
	}
}

// newEgress is the manager's egress identity: the verifier's RA-TLS dials
// go through it, presenting its attested identity without holding the key.
func newEgress() *ratls.EgressIdentity {
	return ratls.NewEgressIdentity(strings.TrimRight(env("PRIVASYS_MANAGER_URL", "http://127.0.0.1:9443"), "/"), os.Getenv("PRIVASYS_CONTAINER_TOKEN"))
}

func startVault(dataDir string, mgr *platform.Manager, egress *ratls.EgressIdentity, gate *vaultbind.GenesisGate) (*vaultbind.Ready, error) {
	ctx, cancel := context.WithTimeout(context.Background(), vaultRunTimeout)
	defer cancel()
	leafB64, _, _, err := mgr.AppIdentity(ctx)
	if err != nil {
		return nil, err
	}
	leaf, err := base64.StdEncoding.DecodeString(leafB64)
	if err != nil {
		return nil, err
	}
	if err := keys.CheckBuildApp(leaf); err != nil {
		log.Fatalf("attribute-verifier: %v", err)
	}
	recordPath := filepath.Join(dataDir, "f5v", groupRecordFile)
	raw, err := os.ReadFile(recordPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	held, err := vaultbind.ParseGroupRecord(raw)
	if err != nil {
		return nil, err
	}
	return vaultbind.Start{
		Client:   &http.Client{Timeout: 20 * time.Second},
		BaseURL:  os.Getenv("PRIVASYS_CONTROL_PLANE_URL"),
		AppID:    strings.ToLower(os.Getenv("PRIVASYS_APP_ID")),
		Identity: mgr,
		Connect:  egress.ConnectCompat,
		Leaf:     leaf,
		Genesis:  gate.Await,
		Held:     held,
		Record: func(r vaultbind.GroupRecord) error {
			b, err := json.Marshal(r)
			if err != nil {
				return err
			}
			return writeFileAtomic(recordPath, b)
		},
	}.Run(ctx)
}

// groupRecordFile is the volume record of the group that held the key at
// the last good start: where a carry after a vault roll looks.
const groupRecordFile = "vault-group.json"

// writeFileAtomic writes path through a synced temporary file and a rename.
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// bootServer answers while the vault keys come up: /health, so the runtime
// keeps the container, and /vault/genesis for the owner's approval (the
// runtime admits only the owner to it, per the manifest).
func bootServer(port string, gate *vaultbind.GenesisGate) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"starting","detail":"vault keys not ready"}`))
	})
	mux.Handle("/vault/genesis", gate.Handler())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"starting: vault keys not ready"}`))
	})
	s := &http.Server{Addr: ":" + port, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("attribute-verifier: boot server: %v", err)
		}
	}()
	return s
}

// configCompleteAttempts bounds the boot-phase config-complete report.
const configCompleteAttempts = 12

// reportConfigured tells the runtime the verifier is configured, retrying
// with backoff while the manager is slow to answer after a start.
func reportConfigured(mgr *platform.Manager) {
	wait := 5 * time.Second
	for i := 1; i <= configCompleteAttempts; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := mgr.ConfigComplete(ctx)
		cancel()
		if err == nil {
			log.Printf("attribute-verifier: config-complete reported during vault start")
			return
		}
		log.Printf("attribute-verifier: config-complete during vault start, attempt %d of %d: %v", i, configCompleteAttempts, err)
		time.Sleep(wait)
		if wait < time.Minute {
			wait *= 2
		}
	}
	log.Printf("attribute-verifier: ALERT: config-complete not reported; /vault/genesis stays held until a restart")
}
