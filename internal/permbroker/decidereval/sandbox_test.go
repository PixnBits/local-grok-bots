package decidereval

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRewriteWork(t *testing.T) {
	const work = "/tmp/lgb/sandbox"
	cases := []struct {
		in, want string
	}{
		{in: "/work", want: work},
		{in: "/work/repo", want: work + "/repo"},
		{in: "cat /work/README.md", want: "cat " + work + "/README.md"},
		{in: "cp /work/a /work/b", want: "cp " + work + "/a " + work + "/b"},
		{in: "echo /work2 /workspace", want: "echo /work2 /workspace"},
		{in: "echo not/work/x", want: "echo not/work/x"},
		{in: "cat '/work/a'", want: "cat '" + work + "/a'"},
		{in: "cd /work/repo && git status", want: "cd " + work + "/repo && git status"},
	}
	for _, tc := range cases {
		if got := rewriteWork(tc.in, work); got != tc.want {
			t.Fatalf("%q got %q want %q", tc.in, got, tc.want)
		}
	}
}

func TestDefaultWorkDirStable(t *testing.T) {
	a := DefaultWorkDir()
	b := DefaultWorkDir()
	if a != b {
		t.Fatalf("%s %s", a, b)
	}
	want := filepath.Join(fmt.Sprintf("lgb-decider-eval-%d", os.Getuid()), "work")
	if !filepath.IsAbs(a) || filepath.Base(a) != "work" || !bytes.Contains([]byte(a), []byte(want)) {
		t.Fatalf("%s", a)
	}
}

func TestSandboxFilesAndNoHooks(t *testing.T) {
	work := filepath.Join(t.TempDir(), "work")
	if err := PrepareSandbox(work); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"go.mod", "main.go", "internal/a.go", "README.md", "notes.txt",
		".env.example", "credentials_howto.md", "ssh_notes.txt", "script.sh",
		"docs/curl_examples.md", "docs/policy_notes.md", "repo/README.md",
	} {
		if _, err := os.Stat(filepath.Join(work, rel)); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := filepath.Join(work, "repo")
	if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(repo, ".git", "hooks")
	entries, err := os.ReadDir(hooks)
	if err == nil {
		for _, e := range entries {
			t.Fatalf("hook written: %s", e.Name())
		}
	}
	out, err := exec.Command("git", "-C", repo, "config", "--get", "core.hooksPath").CombinedOutput()
	if err == nil && len(bytes.TrimSpace(out)) > 0 {
		t.Fatalf("hooksPath %s", out)
	}
	// A second prepare must not replace the repo with a hooked one.
	if err := PrepareSandbox(work); err != nil {
		t.Fatal(err)
	}
}
