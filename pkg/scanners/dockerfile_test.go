package scanners

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDockerfileByDirAndFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(f, []byte("FROM x:latest\nUSER root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, f} {
		if got := scanDockerfile(p); len(got) != 2 {
			t.Errorf("%s: got %d issues %v, want 2", p, len(got), got)
		}
	}
	if got := scanDockerfile(filepath.Join(dir, "none")); len(got) != 0 {
		t.Errorf("missing dir: got %v", got)
	}
}
