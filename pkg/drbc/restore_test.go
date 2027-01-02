package drbc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func archive(t *testing.T, name, body string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o100644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestDecompressRestoresAndTruncates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	for _, body := range []string{"a longer first version", "short"} {
		if err := decompressProject(archive(t, "sub/f.txt", body), dir); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "sub", "f.txt"))
		if err != nil || string(got) != body {
			t.Fatalf("got %q, %v; want %q", got, err, body)
		}
	}
}

func TestDecompressRejectsTraversal(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"../evil.txt", "a/../../evil.txt", "/evil.txt"} {
		if err := decompressProject(archive(t, name, "x"), filepath.Join(base, "out")); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "evil.txt")); err == nil {
		t.Error("a file was written outside the target")
	}
}

func TestDecompressRefusesSymlinkOut(t *testing.T) {
	base := t.TempDir()
	out, outside := filepath.Join(base, "out"), filepath.Join(base, "outside")
	for _, d := range []string{out, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(out, "link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := decompressProject(archive(t, "link/evil.txt", "x"), out); err == nil {
		t.Error("expected an error")
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); err == nil {
		t.Error("a file was written through the symlink")
	}
}
