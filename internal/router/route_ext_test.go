package router

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateCacheExtDoesNotAliasSources(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exact.txt")
	body := "# comment\n\nfrom-file.example\n  FROM-FILE.example  \n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	full := make([]string, 4)
	full[0] = "inline.example"
	full[1] = "spare-1"
	full[2] = "spare-2"
	full[3] = "spare-3"
	sources := full[:1]

	r := &Route{
		Sources:     sources,
		Ext:         path,
		Destination: EgressDirect,
		MatchType:   TypeExact,
	}
	if err := r.GenerateCache(); err != nil {
		t.Fatal(err)
	}
	if len(r.Sources) != 1 || r.Sources[0] != "inline.example" {
		t.Fatalf("Sources mutated: %#v", r.Sources)
	}
	if full[1] != "spare-1" || full[2] != "spare-2" || full[3] != "spare-3" {
		t.Fatalf("ext append overwrote Sources backing array: %#v", full)
	}
	if !r.Match("inline.example") || !r.Match("from-file.example") {
		t.Fatal("expected inline and file entries to match")
	}
	if err := r.GenerateCache(); err != nil {
		t.Fatal(err)
	}
	if len(r.cache.ExactMap) != 2 {
		t.Fatalf("exact map len = %d, want 2 after a second GenerateCache", len(r.cache.ExactMap))
	}
}

func TestGenerateCacheExtRejectsOversizeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.txt")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := []byte(strings.Repeat("a.example\n", 1024))
	var written int64
	for written <= maxRouteExtBytes {
		n, err := f.Write(chunk)
		if err != nil {
			t.Fatal(err)
		}
		written += int64(n)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	r := &Route{Ext: path, Destination: EgressDirect, MatchType: TypeExact}
	err = r.GenerateCache()
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("GenerateCache() = %v, want size limit error", err)
	}
}

func TestGenerateCacheExtRejectsOverlongLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "long.txt")
	line := strings.Repeat("a", maxRouteExtLine+1) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Route{Ext: path, Destination: EgressDirect, MatchType: TypeDomain}
	err := r.GenerateCache()
	if err == nil || !strings.Contains(err.Error(), "line exceeds") {
		t.Fatalf("GenerateCache() = %v, want line limit error", err)
	}
}
