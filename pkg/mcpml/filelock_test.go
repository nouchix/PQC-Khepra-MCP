package mcpml

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/nouchix/khepra-pqc/sign"
)

func TestOpenFileLedger_InterProcessLock(t *testing.T) {
	key, err := sign.GenerateKey()
	if err != nil {
		t.Fatalf("sign.GenerateKey: %v", err)
	}
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	l1, err := OpenFileLedger(key, path)
	if err != nil {
		t.Fatalf("first OpenFileLedger: %v", err)
	}

	if l2, err := OpenFileLedger(key, path); err == nil {
		_ = l2.Close()
		_ = l1.Close()
		t.Fatal("expected second OpenFileLedger on locked file to fail")
	} else if !strings.Contains(err.Error(), "locked") {
		_ = l1.Close()
		t.Fatalf("expected locked error, got: %v", err)
	}

	if err := l1.Close(); err != nil {
		t.Fatalf("l1.Close: %v", err)
	}
	l3, err := OpenFileLedger(key, path)
	if err != nil {
		t.Fatalf("OpenFileLedger after unlock: %v", err)
	}
	_ = l3.Close()
}
