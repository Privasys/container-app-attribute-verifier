// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package issuance

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecordCountReload(t *testing.T) {
	dir := t.TempDir()
	r, err := OpenFileRecord(dir, "i1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 3, 4, 10, 40, 0, 0, time.UTC)
	r.Record("a", 1, "https://s/0", now.Add(-25*time.Hour))
	r.Record("a", 2, "https://s/0", now.Add(-time.Hour))
	r.Record("a", 3, "https://s/0", now)
	r.Record("b", 4, "https://s/0", now)
	if n, _ := r.CountSince("a", now.Add(-24*time.Hour)); n != 2 {
		t.Fatalf("count %d, want 2", n)
	}
	r.Close()

	// A torn last line is dropped, and appending continues cleanly.
	f, _ := os.OpenFile(filepath.Join(dir, "i1.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte(`{"jti":"a","idx":9`))
	f.Close()
	r, err = OpenFileRecord(dir, "i1")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.ForSource("a"); len(got) != 3 || got[2].Idx != 3 {
		t.Fatalf("after reload: %+v", got)
	}
	r.Record("a", 5, "https://s/0", now)
	r.Close()
	r, _ = OpenFileRecord(dir, "i1")
	defer r.Close()
	if got := r.ForSource("a"); len(got) != 4 {
		t.Fatalf("after append on a repaired file: %+v", got)
	}
	for _, e := range r.ForSource("a") {
		if e.Hour%3600 != 0 {
			t.Fatal("a time finer than the hour was kept")
		}
	}
	if _, err := OpenFileRecord(dir, "../x"); err == nil {
		t.Fatal("a path as name accepted")
	}
}
