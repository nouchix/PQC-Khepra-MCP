package sca

import (
	"fmt"
	"os"
	"path/filepath"
)

// resolveInWorkingDir returns the absolute form of path after checking that it
// exists inside the current working directory tree. The check goes through an
// os.Root, so a symlink that leads outside the tree is refused as well. It fails
// closed if the working directory cannot be determined.
func resolveInWorkingDir(path string) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("cannot determine working directory: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("cannot resolve path: %w", err)
	}
	rel, err := filepath.Rel(cwd, abs)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("path %q escapes working directory", path)
	}
	root, err := os.OpenRoot(cwd)
	if err != nil {
		return "", fmt.Errorf("cannot open working directory: %w", err)
	}
	defer root.Close()
	if _, err := root.Stat(rel); err != nil {
		return "", fmt.Errorf("path is missing or escapes working directory: %w", err)
	}
	return abs, nil
}
