// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"errors"
	"testing"
)

type flaky struct {
	fails int
	err   error
	calls int
}

func (f *flaky) Load(string) (uint64, [32]byte, bool, error) { return 0, [32]byte{}, false, nil }
func (f *flaky) Advance(string, uint64, [32]byte, [32]byte) error {
	f.calls++
	if f.calls <= f.fails {
		return f.err
	}
	return nil
}

func TestAdvanceWithRetry(t *testing.T) {
	f := &flaky{fails: AdvanceRetries - 1, err: errors.New("timeout")}
	if err := AdvanceWithRetry(f, "n", 0, [32]byte{}, [32]byte{1}); err != nil || f.calls != AdvanceRetries {
		t.Fatalf("transient failures: %v after %d calls", err, f.calls)
	}
	f = &flaky{fails: AdvanceRetries, err: errors.New("timeout")}
	if err := AdvanceWithRetry(f, "n", 0, [32]byte{}, [32]byte{1}); err == nil {
		t.Fatal("persistent failure reported as success")
	}
	for _, e := range []error{ErrMismatch, ErrConflict} {
		f = &flaky{fails: 10, err: e}
		if err := AdvanceWithRetry(f, "n", 0, [32]byte{}, [32]byte{1}); !errors.Is(err, e) || f.calls != 1 {
			t.Fatalf("%v retried %d times", e, f.calls)
		}
	}
}
