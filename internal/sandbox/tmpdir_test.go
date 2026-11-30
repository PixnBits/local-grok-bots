package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJailWorkTmpPersists(t *testing.T) {
	ws := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := prepare(ctx, Request{Workspace: ws, Command: "true"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if !envHas(p.env, "TMPDIR=/work/.tmp") {
		t.Fatal(strings.Join(p.env, "\n"))
	}
	dir := filepath.Join(ws, ".tmp")
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("tmp: %v", err)
	}
	marker := filepath.Join(dir, "keep")
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p2, err := prepare(ctx, Request{Workspace: ws, Command: "true"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.close()
	if !envHas(p2.env, "TMPDIR=/work/.tmp") {
		t.Fatal(strings.Join(p2.env, "\n"))
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("temp file did not survive: %v", err)
	}

	linked := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(linked, ".tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(ctx, Request{Workspace: linked, Command: "true"}, linked); err == nil {
		t.Fatal("symlink temp dir was accepted")
	}

	fileWS := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileWS, ".tmp"), []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(ctx, Request{Workspace: fileWS, Command: "true"}, fileWS); err == nil {
		t.Fatal("file temp dir was accepted")
	}
}

func TestJailWorkTmpIgnoredInGit(t *testing.T) {
	ws := t.TempDir()
	gitInit(t, ws)
	gitignore := filepath.Join(ws, ".gitignore")
	if err := os.WriteFile(gitignore, []byte("keep-me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := prepare(ctx, Request{Workspace: ws, Command: "true"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if err := os.WriteFile(filepath.Join(ws, ".tmp", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := gitPorcelain(t, ws)
	if strings.Contains(status, ".tmp") {
		t.Fatalf("tmp showed in git status:\n%s", status)
	}

	p2, err := prepare(ctx, Request{Workspace: ws, Command: "true"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.close()
	got, err := os.ReadFile(filepath.Join(ws, ".git", "info", "exclude"))
	if err != nil {
		t.Fatal(err)
	}
	if n := countExactLines(string(got), ".tmp/"); n != 1 {
		t.Fatalf("exclude .tmp/ count %d:\n%s", n, got)
	}
	body, err := os.ReadFile(gitignore)
	if err != nil || string(body) != "keep-me\n" {
		t.Fatalf("gitignore %q %v", body, err)
	}
}

func TestJailWorkTmpCreatesGitInfoExclude(t *testing.T) {
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(ws, ".git", "info", "exclude"))
	if err != nil {
		t.Fatal(err)
	}
	if n := countExactLines(string(got), ".tmp/"); n != 1 {
		t.Fatalf("exclude .tmp/ count %d:\n%s", n, got)
	}
}

func gitInit(t *testing.T, dir string) {
	t.Helper()
	cmd := exec.Command("git", "init", "--quiet")
	cmd.Dir = dir
	cmd.Env = gitTestEnv(dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
}

func gitPorcelain(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("git", "status", "--porcelain=v1", "-uall")
	cmd.Dir = dir
	cmd.Env = gitTestEnv(dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git status: %v\n%s", err, out)
	}
	return string(out)
}

func gitTestEnv(dir string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_TERMINAL_PROMPT=0",
	}
}

func countExactLines(text, want string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			n++
		}
	}
	return n
}
