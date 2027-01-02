package sca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveInWorkingDir(t *testing.T) {
	base := t.TempDir()
	cwd := filepath.Join(base, "cwd")
	if err := os.MkdirAll(filepath.Join(cwd, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	for _, p := range []string{".", "proj", filepath.Join(cwd, "proj")} {
		if got, err := resolveInWorkingDir(p); err != nil || !filepath.IsAbs(got) {
			t.Errorf("%s: got %q, %v", p, got, err)
		}
	}
	for _, p := range []string{"..", base, "missing"} {
		if _, err := resolveInWorkingDir(p); err == nil {
			t.Errorf("%s: expected an error", p)
		}
	}
	if err := os.Symlink(base, filepath.Join(cwd, "link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := resolveInWorkingDir("link"); err == nil {
		t.Error("expected a symlink out of the tree to be refused")
	}
}
