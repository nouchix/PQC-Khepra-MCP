package stig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDirForPatterns(t *testing.T) {
	base := t.TempDir()
	if scanDirForPatterns(base, "docs", []string{"rotation"}) {
		t.Error("missing docs directory should not match")
	}
	if err := os.Mkdir(filepath.Join(base, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "docs", "k.md"), []byte("Key Rotation"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !scanDirForPatterns(base, "docs", []string{"rotation"}) {
		t.Error("expected a match")
	}
	if scanDirForPatterns(base, "docs", []string{"absent"}) {
		t.Error("unexpected match")
	}
}
