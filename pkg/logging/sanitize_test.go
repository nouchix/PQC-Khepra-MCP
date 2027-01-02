package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestSanitizeForLog(t *testing.T) {
	if got := SanitizeForLog("a\nb\rc\td\x00e é"); got != "a b c d e é" {
		t.Errorf("got %q", got)
	}
}

func TestArgsToAttrsSanitizesValues(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, nil))
	l.LogAttrs(t.Context(), slog.LevelInfo, "m",
		argsToAttrs([]any{"s", "x\ny", "e", errors.New("p\nq"), "n", 7, "k\nz", "v"})...)
	out := buf.String()
	for _, want := range []string{`s="x y"`, `e="p q"`, "n=7", `"k z"=v`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %q", want, out)
		}
	}
}
