// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package wia

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// LevelUnverified is what privasys.id writes in a WIA whose device
// attestation it could not check (soft mode).
const LevelUnverified = "unverified"

// Platforms a WIA can name.
var Platforms = []string{"android", "ios"}

// Policy decides what an unverified WIA may do (Security, 2026-12-13): on
// a platform privasys.id has made strict (its IDP_WIA_STRICT_PLATFORMS,
// mirrored here from the same setting), an unverified WIA, or one with no
// level at all, is refused; on any other platform it is only counted, so
// no wallet loses a supported feature before that platform goes strict.
type Policy struct {
	mu     sync.Mutex
	strict map[string]bool
	counts map[string]int
}

// ValidatePlatforms checks a strict-platforms setting.
func ValidatePlatforms(ps []string) error {
	for _, p := range ps {
		ok := false
		for _, k := range Platforms {
			ok = ok || p == k
		}
		if !ok {
			return fmt.Errorf("wia: unknown platform %q", p)
		}
	}
	return nil
}

// SetStrict replaces the strict platforms.
func (p *Policy) SetStrict(ps []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.strict = map[string]bool{}
	for _, s := range ps {
		p.strict[s] = true
	}
}

// Check applies the policy to a verified WIA.
func (p *Policy) Check(info *Info) error {
	if info.Level != "" && info.Level != LevelUnverified {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.strict[info.Platform] || (info.Platform == "" && len(p.strict) > 0) {
		return errors.New("wia: this wallet's device attestation is not verified; update the wallet")
	}
	if p.counts == nil {
		p.counts = map[string]int{}
	}
	plat := info.Platform
	if plat == "" {
		plat = "none"
	}
	ver := info.WalletVersion
	if ver == "" {
		ver = "none"
	}
	p.counts[clean(plat)+" "+clean(ver)]++
	return nil
}

// clean keeps a logged value short and printable.
func clean(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}

// TakeCounts returns "platform version count" lines since the last call
// and resets them: counts and wallet versions only, nothing else.
func (p *Policy) TakeCounts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.counts))
	for k, n := range p.counts {
		out = append(out, fmt.Sprintf("%s %d", k, n))
	}
	p.counts = nil
	sort.Strings(out)
	return out
}
