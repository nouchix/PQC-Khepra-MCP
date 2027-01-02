package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// A line break inside any kind of value must not start a new audit line.
func TestAuditLineCannotBeForged(t *testing.T) {
	const forged = "x\n2027-01-01T00:00:00Z|INFO|forged"
	for name, v := range map[string]any{
		"string": forged, "error": errors.New(forged), "list": []string{forged},
		"struct": struct{ A string }{forged}, "map": map[string]string{"k": forged},
	} {
		line := formatDAGEntry(slog.LevelInfo, "m", "v", v)
		if strings.ContainsAny(line, "\r\n") {
			t.Errorf("%s: audit entry has a line break: %q", name, line)
		}
		var out bytes.Buffer
		slog.New(slog.NewJSONHandler(&out, nil)).Info("m", argsToAny(argsToAttrs([]any{"v", v}))...)
		if strings.Count(out.String(), "\n") != 1 || strings.Contains(out.String(), "!ERROR") {
			t.Errorf("%s: bad stdout line: %q", name, out.String())
		}
	}
}

func argsToAny(attrs []slog.Attr) []any {
	out := make([]any, len(attrs))
	for i, a := range attrs {
		out[i] = a
	}
	return out
}
