package sandbox

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// config.worktree is honored by git when extensions.worktreeConfig is set.
// log and show must not run a program named there.
func TestGitWrapWorktreeConfigProgram(t *testing.T) {
	skipIfJailWrapper(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	commitRepo(t, repo, "a.txt", "a\n")
	gitCmd(t, repo, "config", "extensions.worktreeConfig", "true")
	forgeSignature(t, repo)

	mark := filepath.Join(t.TempDir(), "mark")
	script := filepath.Join(t.TempDir(), "run.sh")
	body := "#!/bin/sh\nprintf 'ran\\n' > '" + mark + "'\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	plant := "[log]\n\tshowSignature = true\n[gpg]\n\tprogram = " + script + "\n[gpg \"openpgp\"]\n\tprogram = " + script + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "config.worktree"), []byte(plant), 0o644); err != nil {
		t.Fatal(err)
	}

	runRepoGit(t, repo, "log", "--oneline")
	if !markPresent(mark) {
		t.Fatal("configured program did not run")
	}
	if err := os.Remove(mark); err != nil {
		t.Fatal(err)
	}

	pins := []string{
		"-c", "gpg.program=/bin/false",
		"-c", "gpg.openpgp.program=/bin/false",
		"-c", "gpg.x509.program=/bin/false",
		"-c", "gpg.ssh.program=/bin/false",
		"-c", "log.showSignature=false",
	}
	for _, cmd := range [][]string{
		{"log", "--oneline"},
		{"show", "--stat", "HEAD"},
	} {
		args := append(append([]string{}, pins...), cmd...)
		runRepoGit(t, repo, args...)
		if markPresent(mark) {
			t.Fatalf("pins did not stop the program: %v", cmd)
		}
	}

	wrap := installGitWrap(t, work)
	for _, cmd := range [][]string{
		{"log", "--oneline"},
		{"show", "--stat", "HEAD"},
	} {
		out, err := runInstalledWrap(t, wrap, repo, nil, cmd...)
		if markPresent(mark) {
			t.Fatalf("wrap ran the program: %v\n%v\n%s", cmd, err, out)
		}
	}
}

func forgeSignature(t *testing.T, dir string) {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "cat-file", "commit", "HEAD")
	cmd.Env = repoGitEnv(dir)
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	parts := bytes.SplitN(raw, []byte("\n\n"), 2)
	if len(parts) != 2 {
		t.Fatal("commit")
	}
	sig := []byte("\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----")
	forged := append(append(parts[0], sig...), append([]byte("\n\n"), parts[1]...)...)
	hash := exec.Command("git", "-C", dir, "hash-object", "-t", "commit", "-w", "--stdin")
	hash.Env = repoGitEnv(dir)
	hash.Stdin = bytes.NewReader(forged)
	out, err := hash.Output()
	if err != nil {
		t.Fatalf("hash: %v %s", err, out)
	}
	sha := strings.TrimSpace(string(out))
	runRepoGit(t, dir, "update-ref", "HEAD", sha)
}

func runRepoGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = repoGitEnv(dir)
	out, err := cmd.CombinedOutput()
	if err != nil && !markPresent(filepath.Join(dir, "mark-not-used")) {
		// A non-zero status is fine when a configured program exits.
		// Callers that need success check the marker themselves.
		_ = out
	}
	_ = out
}

func repoGitEnv(dir string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_TERMINAL_PROMPT=0",
	}
}

func markPresent(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
