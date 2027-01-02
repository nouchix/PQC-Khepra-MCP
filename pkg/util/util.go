package util

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/user"
)

func HomeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	usr, _ := user.Current()
	if usr != nil {
		return usr.HomeDir
	}
	return "."
}

func EnsureDir(path string, mode os.FileMode) error {
	return os.MkdirAll(path, mode)
}

func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil { return err }
	return os.WriteFile(path, b, 0o600)
}

func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

