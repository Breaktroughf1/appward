package source

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, d := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(d)
	}
	zw.Close()
	return buf.Bytes()
}

func collect(t *testing.T, w *Walker, target string) ([]string, []string) {
	t.Helper()
	var names, warns []string
	w.Warn = func(s string) { warns = append(warns, s) }
	if err := w.Walk(context.Background(), target, func(a Artifact) error {
		names = append(names, a.Name)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return names, warns
}

func TestNestedXAPKAndSkips(t *testing.T) {
	dir := t.TempDir()
	inner := zipOf(t, map[string][]byte{"classes.dex": []byte("dex\n035"), "res/a.png": {1}})
	outer := zipOf(t, map[string][]byte{"base.apk": inner, "manifest.json": []byte(`{}`)})
	os.WriteFile(filepath.Join(dir, "app.xapk"), outer, 0o644)
	os.MkdirAll(filepath.Join(dir, "node_modules", "x"), 0o755)
	os.WriteFile(filepath.Join(dir, "node_modules", "x", "i.js"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "logo.png"), []byte("x"), 0o644)
	names, _ := collect(t, &Walker{Limits: DefaultLimits}, dir)
	got := strings.Join(names, ",")
	if !strings.Contains(got, "app.xapk!base.apk!classes.dex") || !strings.Contains(got, "app.xapk!manifest.json") {
		t.Errorf("nested entries missing: %s", got)
	}
	if strings.Contains(got, "node_modules") || strings.Contains(got, ".png") {
		t.Errorf("skips not applied: %s", got)
	}
}

func TestZipBombLimit(t *testing.T) {
	dir := t.TempDir()
	bomb := zipOf(t, map[string][]byte{"big.bin": bytes.Repeat([]byte{0}, 4<<20), "ok.txt": []byte("hello")})
	p := filepath.Join(dir, "bomb.apk")
	os.WriteFile(p, bomb, 0o644)
	lim := DefaultLimits
	lim.MaxFileBytes = 1 << 20
	names, warns := collect(t, &Walker{Limits: lim}, p)
	if strings.Join(names, ",") != filepath.ToSlash(p)+"!ok.txt" {
		t.Errorf("names: %v", names)
	}
	if len(warns) == 0 {
		t.Error("expected a size-limit warning")
	}
}

// TestDuplicateEntryNamesGetDistinctIDs verifies two archive entries
// sharing a display name still carry distinct artifact IDs, so downstream
// pairing can tell them apart while reports keep showing the same name.
func TestDuplicateEntryNamesGetDistinctIDs(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, data := range []string{"first", "second"} {
		w, err := zw.Create("dup.env")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "app.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []Artifact
	w := &Walker{Limits: DefaultLimits, Warn: func(string) {}}
	if err := w.Walk(context.Background(), p, func(a Artifact) error {
		got = append(got, a)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("artifacts = %d, want 2 duplicate-name entries", len(got))
	}
	if got[0].Name != got[1].Name {
		t.Fatalf("names = %q, %q, want identical display names", got[0].Name, got[1].Name)
	}
	if got[0].ID == "" || got[1].ID == "" || got[0].ID == got[1].ID {
		t.Errorf("IDs = %q, %q, want two distinct non-empty IDs", got[0].ID, got[1].ID)
	}
}

func TestBinaryDetection(t *testing.T) {
	if isBinary([]byte("const a = 'é';")) {
		t.Error("UTF-8 text detected as binary")
	}
	if !isBinary([]byte{0x64, 0x65, 0x78, 0x0a, 0x00}) {
		t.Error("dex detected as text")
	}
}
