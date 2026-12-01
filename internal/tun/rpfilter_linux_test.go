//go:build linux && !android

package tun

import (
	"os"
	"path/filepath"
	"testing"
)

func writeRPFilterTree(t *testing.T, values map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for iface, v := range values {
		if err := os.MkdirAll(filepath.Join(dir, iface), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, iface, "rp_filter"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRelaxRPFilterIn(t *testing.T) {
	cases := []struct {
		name        string
		values      map[string]string
		wantChanged bool
		wantPrev    string
		wantAll     string
	}{
		{"all off", map[string]string{"all": "0", "eth0": "0", "default": "0"}, false, "0", "0"},
		{"all strict", map[string]string{"all": "1", "eth0": "0"}, true, "1", "2"},
		{"one interface strict", map[string]string{"all": "0", "eth0": "1", "lo": "0"}, true, "0", "2"},
		{"default strict", map[string]string{"all": "0", "default": "1"}, true, "0", "2"},
		{"already loose", map[string]string{"all": "2", "eth0": "1"}, false, "2", "2"},
		{"loose interfaces only", map[string]string{"all": "0", "eth0": "2"}, false, "0", "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeRPFilterTree(t, tc.values)
			prev, changed, err := relaxRPFilterIn(dir)
			if err != nil {
				t.Fatalf("relaxRPFilterIn: %v", err)
			}
			if changed != tc.wantChanged || prev != tc.wantPrev {
				t.Fatalf("got prev=%q changed=%v, want prev=%q changed=%v", prev, changed, tc.wantPrev, tc.wantChanged)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "all", "rp_filter"))
			if err != nil {
				t.Fatal(err)
			}
			if got := string(raw); got != tc.wantAll && got != tc.wantAll+"\n" {
				t.Fatalf("conf/all/rp_filter = %q, want %q", got, tc.wantAll)
			}
		})
	}
}

func TestRelaxRPFilterInMissingAll(t *testing.T) {
	if _, _, err := relaxRPFilterIn(t.TempDir()); err == nil {
		t.Fatal("want an error when conf/all/rp_filter is missing")
	}
}
