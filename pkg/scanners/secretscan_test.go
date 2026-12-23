package scanners

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Regression: Antigravity dogfood — the real hard-coded HMAC key in dag.go was missed.
func TestSecretScan_DetectsHardcodedHMACKey(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "dag.go", []byte("package dag\nvar k = hmac.New(sha256.New, []byte(\"khepra-dag-signing\"))\n"))
	writeFile(t, dir, "dag2.go", []byte("package dag\nvar dagHMACKey = []byte(\"khepra-dag-signing\")\n"))
	got, err := RunBuiltInSecretScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range got {
		files[filepath.Base(f.File)] = true
	}
	if !files["dag.go"] || !files["dag2.go"] {
		t.Fatalf("hard-coded HMAC keys not detected: %+v", got)
	}
}

// Regression: os.Getenv(...) on the RHS was reported as a HIGH password.
func TestSecretScan_IgnoresEnvLookups(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "cfg.go", []byte("package x\nfunc f(){ password := os.Getenv(\"DB_PASSWORD\")\n apiKey = os.Getenv(\"API_KEY_LONG_NAME_FOR_TESTS_0123456789\") }\n"))
	got, _ := RunBuiltInSecretScan(dir)
	if len(got) != 0 {
		t.Fatalf("expected no findings for env lookups, got %+v", got)
	}
}

// Regression: matches inside compiled binaries with no extension.
func TestSecretScan_SkipsExtensionlessBinaries(t *testing.T) {
	dir := t.TempDir()
	bin := append([]byte("\x7fELF\x02\x01\x01\x00"), []byte("password=SuperSecret123 hmac.New(sha256.New, []byte(\"abcdefgh\"))")...)
	writeFile(t, dir, "jarvis", bin)
	writeFile(t, dir, "blob", append([]byte("junk\x00\x00"), []byte("password=SuperSecret123")...))
	got, _ := RunBuiltInSecretScan(dir)
	if len(got) != 0 {
		t.Fatalf("binary content must not be scanned, got %+v", got)
	}
}

func TestSecretScan_StillFindsLiteralsAndSkipsPlaceholders(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.py", []byte("password = \"Tr0ub4dor&3xyz\"\n"))
	writeFile(t, dir, "b.py", []byte("password = \"changeme\"\n"))
	writeFile(t, dir, "k.pem", []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"))
	got, _ := RunBuiltInSecretScan(dir)
	files := map[string]bool{}
	for _, f := range got {
		files[filepath.Base(f.File)] = true
	}
	if !files["a.py"] || !files["k.pem"] || files["b.py"] {
		t.Fatalf("unexpected result: %+v", got)
	}
}
