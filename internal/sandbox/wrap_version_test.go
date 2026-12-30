package sandbox

import (
	"strings"
	"testing"
)

// TestGitVersionDoesNotAppendConfig fails when the jail wrapper appends
// -c after git --version and git reports "unknown switch c".
func TestGitVersionDoesNotAppendConfig(t *testing.T) {
	work := t.TempDir()
	wrap := installGitWrap(t, work)
	cases := [][]string{
		{"--version"},
		{"version"},
		{"--version", "--build-options"},
		{"version", "--build-options"},
	}
	for _, args := range cases {
		out, err := runInstalledWrap(t, wrap, work, nil, args...)
		if err != nil || !strings.Contains(out, "git version") || strings.Contains(out, "unknown switch") {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	out, err := runInstalledWrap(t, wrap, work, nil, "--exec-path", "/tmp", "--version")
	if err == nil && strings.Contains(out, "git version") && !strings.Contains(strings.ToLower(out), "denied") {
		t.Fatalf("exec-path with --version skipped the wrapper\n%s", out)
	}
}
