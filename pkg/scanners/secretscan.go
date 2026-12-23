package scanners

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nouchix/PQC-Khepra-MCP/pkg/audit"
)

// compiledSecretRule is a secretPattern with its regexp compiled once.
type compiledSecretRule struct {
	secretPattern
	re *regexp.Regexp
}

// secretRules are compiled once at init (the previous implementation
// recompiled every regex for every line of every file).
//
// Rules deliberately require a quoted string LITERAL on the right-hand side
// for the key/password families. A bare identifier or a call such as
// os.Getenv("X") is not a hard-coded secret and must not be reported.
var secretRules = func() []compiledSecretRule {
	defs := []secretPattern{
		{"AWS Access Key", `AKIA[0-9A-Z]{16}`, "AWS Key", 3.5},
		{"Private Key", `-----BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`, "Private Key", 0},
		{"Generic API Key", `(?i)(api[_-]?key|apikey|api[_-]?secret)["']?\s*[:=]+\s*["']([a-zA-Z0-9_\-]{32,})["']`, "API Key", 3.0},
		{"Password in Code", `(?i)(password|passwd|pwd)\w*["']?\s*(?::=|=|:)\s*["']([^"'\s]{8,})["']`, "Password", 2.5},
		{"JWT Token", `eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+`, "JWT", 3.8},
		// Hard-coded HMAC key passed straight to hmac.New (Go).
		{"Hard-coded HMAC Key", `hmac\.New\([^,()]+,\s*\[\]byte\(\s*"([^"]{6,})"\s*\)`, "HMAC Key", 0},
		// Identifier that names a key/secret assigned a string or []byte literal.
		{"Hard-coded Key Material", `(?i)\b\w*(hmac|signing|secret|master|private)\w*(key|secret|token)\w*\s*(?::=|=|:)\s*(?:\[\]byte\(\s*)?"([^"]{8,})"`, "Hard-coded Key", 0},
	}
	out := make([]compiledSecretRule, 0, len(defs))
	for _, d := range defs {
		out = append(out, compiledSecretRule{d, regexp.MustCompile(d.pattern)})
	}
	return out
}()

var placeholderRe = regexp.MustCompile(`(?i)^(changeme|change[-_]?me|example|placeholder|your[-_ ].*|xxx+|\*+|<.*>|\$\{.*\}|\{\{.*\}\}|test|dummy|todo|none|null)$`)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "__pycache__": true,
}

// looksBinary reports whether data is a compiled/binary artifact rather than
// source text. Content-based, because compiled Go/ELF binaries commonly have
// no file extension (the old extension check missed them, producing
// false positives from string tables inside binaries).
func looksBinary(data []byte) bool {
	if len(data) >= 4 {
		switch {
		case bytes.HasPrefix(data, []byte("\x7fELF")),
			bytes.HasPrefix(data, []byte("MZ")),
			bytes.HasPrefix(data, []byte{0xCF, 0xFA, 0xED, 0xFE}),
			bytes.HasPrefix(data, []byte{0xCA, 0xFE, 0xBA, 0xBE}),
			bytes.HasPrefix(data, []byte("\x00asm")):
			return true
		}
	}
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// RunBuiltInSecretScan performs native secret detection with no external
// tools: compiled regex rules, entropy gating where a rule needs it,
// content-based binary skipping, and literal-only matching for passwords.
func RunBuiltInSecretScan(target string) ([]audit.SecretFinding, error) {
	var secrets []audit.SecretFinding

	err := filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if skipDirs[info.Name()] && path != target {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Size() > 10*1024*1024 || info.Size() == 0 {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".exe", ".bin", ".so", ".dll", ".dylib", ".png", ".jpg", ".gif", ".zip", ".gz", ".wasm":
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil || looksBinary(data) {
			return nil
		}

		for lineNum, line := range strings.Split(string(data), "\n") {
			for _, rule := range secretRules {
				m := rule.re.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				secret := m[0]
				if len(m) > 1 {
					secret = m[len(m)-1] // the captured value
				}
				if placeholderRe.MatchString(secret) {
					continue
				}
				entropy := calculateEntropy(secret)
				if entropy < rule.minEntropy {
					continue
				}
				secrets = append(secrets, audit.SecretFinding{
					File:        path,
					Line:        lineNum + 1,
					Type:        rule.secretType,
					Description: fmt.Sprintf("%s detected", rule.name),
					Entropy:     entropy,
					Redacted:    redactSecret(secret),
				})
			}
		}
		return nil
	})

	return secrets, err
}
