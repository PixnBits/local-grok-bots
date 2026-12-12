package permbroker

import (
	"path/filepath"
	"testing"
)

// TestQuotedPipeIsNotAnOperator locks quote-aware read-only parsing.
// A quoted "|" or "\|" is text. Unquoted "|", "||", ";", redirects, and
// an unquoted backslash stay ineligible.
func TestQuotedPipeIsNotAnOperator(t *testing.T) {
	allows := []string{
		`grep -n "a|b" f`,
		`grep -n 'a|b' f`,
		`grep -n "a\|b" f`,
		`grep -n "func startProxy\|func startPush" internal/a.go`,
		`cat /work/x | grep "a|b"`,
		`cat /work/x | head -1 | grep "x|y"`,
		`grep -n "a\|b" f | head -10`,
	}
	asks := []string{
		`grep -n a|b f`,
		`echo foo\|bar`,
		`grep -n a\|b f`,
		`grep -n "a|b" f || true`,
		`echo "a|b" && echo c`,
		`cat /work/x | sh`,
		`cat /work/x > /work/y`,
		`cat /work/x; cat /work/x`,
		`git status || git diff`,
	}
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\n")
	for _, cmd := range allows {
		t.Run("allow/"+cmd, func(t *testing.T) {
			ops := commandOperators(cmd)
			for _, op := range ops {
				if op != "|" && op != "&&" {
					t.Fatalf("ops %v", ops)
				}
			}
			if cmd == `grep -n "a|b" f` || cmd == `grep -n 'a|b' f` || cmd == `grep -n "a\|b" f` {
				if len(ops) != 0 {
					t.Fatalf("quoted pipe ops %v", ops)
				}
				parsed := ParseCommand(cmd)
				if parsed.Compound || len(parsed.Parts) > 1 {
					t.Fatalf("split %+v", parsed)
				}
			}
			if cmd == `grep -n "a\|b" f | head -10` {
				parsed := ParseCommand(cmd)
				if len(parsed.Parts) != 2 {
					t.Fatalf("parts %d %+v", len(parsed.Parts), parsed.Parts)
				}
			}
			wantReadonlyAllow(t, e, ws, cmd)
		})
	}
	for _, cmd := range asks {
		t.Run("ask/"+cmd, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
}
