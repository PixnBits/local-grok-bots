package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"log"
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

func TestJailWorkTmpSymlinkedExclude(t *testing.T) {
	ws := t.TempDir()
	host := t.TempDir()
	target := filepath.Join(host, "exclude")
	original := []byte("host-exclude\n")
	if err := os.WriteFile(target, original, 0o644); err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(ws, ".git", "info")
	if err := os.MkdirAll(info, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(info, "exclude")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	logs := captureLog(t)
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	assertRealTmp(t, ws)
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("host exclude changed:\n%s", got)
	}
	st, err := os.Lstat(link)
	if err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("exclude link: %v", err)
	}
	if gotLink, err := os.Readlink(link); err != nil || gotLink != target {
		t.Fatalf("exclude link target %q %v", gotLink, err)
	}
	if !bytes.Contains(logs.Bytes(), []byte("workspace temp exclude skipped: link")) {
		t.Fatalf("skip was not logged:\n%s", logs.Bytes())
	}
}

func TestJailWorkTmpSymlinkedInfo(t *testing.T) {
	for _, name := range []string{"with-exclude", "without-exclude"} {
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			host := t.TempDir()
			if name == "with-exclude" {
				if err := os.WriteFile(filepath.Join(host, "exclude"), []byte("host-exclude\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(host, "notes"), []byte("host-notes\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			before := treeText(t, host)
			if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(ws, ".git", "info")
			if err := os.Symlink(host, link); err != nil {
				t.Fatal(err)
			}

			logs := captureLog(t)
			if err := ensureJailTmp(ws); err != nil {
				t.Fatal(err)
			}
			assertRealTmp(t, ws)
			if after := treeText(t, host); after != before {
				t.Fatalf("host info changed:\n%s", after)
			}
			st, err := os.Lstat(link)
			if err != nil || st.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("info link: %v", err)
			}
			if gotLink, err := os.Readlink(link); err != nil || gotLink != host {
				t.Fatalf("info link target %q %v", gotLink, err)
			}
			if !bytes.Contains(logs.Bytes(), []byte("workspace temp exclude skipped: link")) {
				t.Fatalf("skip was not logged:\n%s", logs.Bytes())
			}
		})
	}
}

func TestJailWorkTmpOutsideGitdir(t *testing.T) {
	t.Run("relative", func(t *testing.T) {
		ws := t.TempDir()
		outside, target, marker := outsideExclude(t)
		rel, err := filepath.Rel(ws, outside)
		if err != nil || !escapes(rel) {
			t.Fatalf("fixture rel %q err=%v", rel, err)
		}
		writeGitdir(t, ws, rel)
		before := treeText(t, outside)
		logs := captureLog(t)
		if err := ensureJailTmp(ws); err != nil {
			t.Fatal(err)
		}
		assertRealTmp(t, ws)
		if after := treeText(t, outside); after != before {
			t.Fatalf("outside tree changed:\n%s", after)
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, marker) {
			t.Fatalf("outside exclude %q %v", got, err)
		}
		assertSkip(t, logs, jailTmpSkipPath)
	})
	t.Run("absolute", func(t *testing.T) {
		ws := t.TempDir()
		outside, target, marker := outsideExclude(t)
		if rel, err := filepath.Rel(ws, outside); err != nil || !escapes(rel) {
			t.Fatalf("fixture rel %q err=%v", rel, err)
		}
		writeGitdir(t, ws, outside)
		before := treeText(t, outside)
		logs := captureLog(t)
		if err := ensureJailTmp(ws); err != nil {
			t.Fatal(err)
		}
		assertRealTmp(t, ws)
		if after := treeText(t, outside); after != before {
			t.Fatalf("outside tree changed:\n%s", after)
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, marker) {
			t.Fatalf("outside exclude %q %v", got, err)
		}
		assertSkip(t, logs, jailTmpSkipPath)
	})
	t.Run("commondir", func(t *testing.T) {
		ws := t.TempDir()
		gitDir := filepath.Join(ws, "repo.git")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		outside, _, _ := outsideExclude(t)
		if err := os.WriteFile(filepath.Join(gitDir, "commondir"), []byte(outside+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeGitdir(t, ws, "repo.git")
		before := treeText(t, outside)
		insideBefore := treeText(t, gitDir)
		logs := captureLog(t)
		if err := ensureJailTmp(ws); err != nil {
			t.Fatal(err)
		}
		assertRealTmp(t, ws)
		if after := treeText(t, outside); after != before {
			t.Fatalf("outside tree changed:\n%s", after)
		}
		if after := treeText(t, gitDir); after != insideBefore {
			t.Fatalf("git dir changed:\n%s", after)
		}
		assertSkip(t, logs, jailTmpSkipPath)
	})
	t.Run("malformed", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, ".git"), []byte("not-a-gitdir\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		logs := captureLog(t)
		if err := ensureJailTmp(ws); err != nil {
			t.Fatal(err)
		}
		assertRealTmp(t, ws)
		assertSkip(t, logs, jailTmpSkipPath)
	})
}

func TestJailWorkTmpGitdirSymlink(t *testing.T) {
	t.Run("git-file", func(t *testing.T) {
		ws := t.TempDir()
		outside, target, marker := outsideExclude(t)
		if err := os.Symlink(outside, filepath.Join(ws, ".git")); err != nil {
			t.Fatal(err)
		}
		logs := captureLog(t)
		if err := ensureJailTmp(ws); err != nil {
			t.Fatal(err)
		}
		assertRealTmp(t, ws)
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, marker) {
			t.Fatalf("outside exclude %q %v", got, err)
		}
		assertSkip(t, logs, jailTmpSkipLink)
	})
	t.Run("component", func(t *testing.T) {
		ws := t.TempDir()
		real := filepath.Join(ws, "real.git")
		if err := os.MkdirAll(filepath.Join(real, "info"), 0o755); err != nil {
			t.Fatal(err)
		}
		marker := []byte("inside-exclude\n")
		target := filepath.Join(real, "info", "exclude")
		if err := os.WriteFile(target, marker, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real.git", filepath.Join(ws, "via")); err != nil {
			t.Fatal(err)
		}
		writeGitdir(t, ws, "via")
		logs := captureLog(t)
		if err := ensureJailTmp(ws); err != nil {
			t.Fatal(err)
		}
		assertRealTmp(t, ws)
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, marker) {
			t.Fatalf("exclude through link %q %v", got, err)
		}
		st, err := os.Lstat(filepath.Join(ws, "via"))
		if err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("via: %v", err)
		}
		assertSkip(t, logs, jailTmpSkipLink)
	})
}

func TestJailWorkTmpSeparateGitDir(t *testing.T) {
	ws := t.TempDir()
	gitDir := filepath.Join(ws, "repo.git")
	runGit(t, ws, "init", "--separate-git-dir", gitDir, "--quiet")
	writeGitdir(t, ws, "repo.git")
	if err := os.WriteFile(filepath.Join(ws, ".gitignore"), []byte("keep-me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	assertRealTmp(t, ws)
	assertTmpHidden(t, ws)
	got, err := os.ReadFile(filepath.Join(gitDir, "info", "exclude"))
	if err != nil {
		t.Fatal(err)
	}
	if n := countExactLines(string(got), ".tmp/"); n != 1 {
		t.Fatalf("exclude .tmp/ count %d:\n%s", n, got)
	}
	body, err := os.ReadFile(filepath.Join(ws, ".gitignore"))
	if err != nil || string(body) != "keep-me\n" {
		t.Fatalf("gitignore %q %v", body, err)
	}
	st, err := os.Lstat(filepath.Join(ws, ".git"))
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf(".git file: %v", err)
	}
}

func TestJailWorkTmpLinkedWorktree(t *testing.T) {
	ws := t.TempDir()
	gitDir, commonDir := gitWorktreeInside(t, ws)
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	if err := ensureJailTmp(ws); err != nil {
		t.Fatal(err)
	}
	assertRealTmp(t, ws)
	assertTmpHidden(t, ws)
	got, err := os.ReadFile(filepath.Join(commonDir, "info", "exclude"))
	if err != nil {
		t.Fatal(err)
	}
	if n := countExactLines(string(got), ".tmp/"); n != 1 {
		t.Fatalf("common exclude .tmp/ count %d:\n%s", n, got)
	}
	per := filepath.Join(gitDir, "info", "exclude")
	if b, err := os.ReadFile(per); err == nil && countExactLines(string(b), ".tmp/") != 0 {
		t.Fatalf("per-worktree exclude has .tmp/:\n%s", b)
	}
}

func writeGitdir(t *testing.T, ws, pointer string) {
	t.Helper()
	body := "gitdir: " + pointer + "\n"
	if err := os.WriteFile(filepath.Join(ws, ".git"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func outsideExclude(t *testing.T) (dir, target string, marker []byte) {
	t.Helper()
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "info"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker = []byte("outside-exclude\n")
	target = filepath.Join(dir, "info", "exclude")
	if err := os.WriteFile(target, marker, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, target, marker
}

func assertSkip(t *testing.T, logs *bytes.Buffer, reason string) {
	t.Helper()
	want := "workspace temp exclude skipped: " + reason
	if !bytes.Contains(logs.Bytes(), []byte(want)) {
		t.Fatalf("skip was not logged, want %q:\n%s", want, logs.Bytes())
	}
}

func assertTmpHidden(t *testing.T, ws string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(ws, "visible"), []byte("v"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".tmp", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := gitPorcelain(t, ws)
	if !strings.Contains(status, "visible") {
		t.Fatalf("git status missing visible file:\n%s", status)
	}
	if strings.Contains(status, ".tmp") {
		t.Fatalf("tmp showed in git status:\n%s", status)
	}
}

func gitWorktreeInside(t *testing.T, ws string) (gitDir, commonDir string) {
	t.Helper()
	main := t.TempDir()
	gitInit(t, main)
	runGit(t, main, "commit", "--quiet", "--allow-empty", "-m", "init")
	runGit(t, main, "worktree", "add", "--detach", "--quiet", ws)
	raw, err := os.ReadFile(filepath.Join(ws, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	const prefix = "gitdir:"
	if !strings.HasPrefix(line, prefix) {
		t.Fatalf("gitdir file: %q", raw)
	}
	old := strings.TrimSpace(line[len(prefix):])
	commonDir = filepath.Join(ws, "common.git")
	if err := os.Rename(filepath.Join(main, ".git"), commonDir); err != nil {
		t.Fatal(err)
	}
	gitDir = filepath.Join(commonDir, "worktrees", filepath.Base(old))
	st, err := os.Lstat(gitDir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("worktree git dir: %v", err)
	}
	writeGitdir(t, ws, gitDir)
	common, err := os.ReadFile(filepath.Join(gitDir, "commondir"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(common)) != "../.." {
		t.Fatalf("commondir %q", common)
	}
	if _, err := os.ReadFile(filepath.Join(commonDir, "info", "exclude")); err != nil {
		t.Fatal(err)
	}
	_ = gitPorcelain(t, ws)
	return gitDir, commonDir
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = gitTestEnv(dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func assertRealTmp(t *testing.T, ws string) {
	t.Helper()
	st, err := os.Lstat(filepath.Join(ws, ".tmp"))
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("tmp: %v", err)
	}
}

func treeText(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "%s -> %s\n", rel, target)
			return nil
		}
		if d.IsDir() {
			fmt.Fprintf(&b, "%s/\n", rel)
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %q\n", rel, body)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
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
