package sandbox

import (
	"os"
	"path/filepath"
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

// TestGitVersionEarlyExecArgv fails when a version shape other than the
// four bare forms execs git with only the version arguments, or when one
// of those four forms passes any other argument.
func TestGitVersionEarlyExecArgv(t *testing.T) {
	work := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "argv.log")
	fake := filepath.Join(t.TempDir(), "git")
	script := "#!/bin/sh\n" +
		"log=" + shellQuote(logPath) + "\n" +
		"{\n" +
		"  printf 'CALL'\n" +
		"  for a in \"$@\"; do\n" +
		"    printf '\\t%s' \"$a\"\n" +
		"  done\n" +
		"  printf '\\n'\n" +
		"} >> \"$log\"\n" +
		"exit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	wrap := installGitWrapReal(t, work, fake, gitWrapOpts{Grant: true, Name: "Ada", Email: "bot@localhost"})
	bare := [][]string{
		{"--version"},
		{"version"},
		{"--version", "--build-options"},
		{"version", "--build-options"},
	}
	early := map[string]bool{
		"--version":                  true,
		"version":                    true,
		"--version\t--build-options": true,
		"version\t--build-options":   true,
	}
	for _, args := range bare {
		if err := os.WriteFile(logPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := runInstalledWrap(t, wrap, work, nil, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		calls := readGitCalls(t, logPath)
		if len(calls) != 1 || strings.Join(calls[0], "\t") != strings.Join(args, "\t") {
			t.Fatalf("git %v calls %q", args, calls)
		}
	}
	bad := [][]string{
		{"version", "extra"},
		{"-C", work, "version"},
		{"--", "version"},
		{"--exec-path=/tmp", "--version"},
	}
	for _, args := range bad {
		if err := os.WriteFile(logPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		_, _ = runInstalledWrap(t, wrap, work, nil, args...)
		for _, call := range readGitCalls(t, logPath) {
			if early[strings.Join(call, "\t")] {
				t.Fatalf("git %v took the early path %q", args, call)
			}
		}
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func readGitCalls(t *testing.T, path string) [][]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		return nil
	}
	var calls [][]string
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if !strings.HasPrefix(line, "CALL") {
			t.Fatalf("log line %q", line)
		}
		rest := strings.TrimPrefix(line, "CALL")
		if rest == "" {
			calls = append(calls, []string{})
			continue
		}
		if !strings.HasPrefix(rest, "\t") {
			t.Fatalf("log line %q", line)
		}
		calls = append(calls, strings.Split(rest[1:], "\t"))
	}
	return calls
}
