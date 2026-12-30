package permbroker

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// stockGitLFSConfig is the git-lfs block installed in a host system or
// global config. Tests write it only under temp paths.
const stockGitLFSConfig = "[filter \"lfs\"]\n" +
	"\tclean = git-lfs clean -- %f\n" +
	"\tsmudge = git-lfs smudge -- %f\n" +
	"\tprocess = git-lfs filter-process\n" +
	"\trequired = true\n"

func pinStockLFS(t *testing.T, home, userHome string) {
	t.Helper()
	sys := filepath.Join(t.TempDir(), "gitconfig")
	mustWrite(t, sys, stockGitLFSConfig)
	pinSystemGit(t, sys)
	mustWrite(t, filepath.Join(home, ".gitconfig"), stockGitLFSConfig)
	mustWrite(t, filepath.Join(userHome, ".gitconfig"), stockGitLFSConfig)
	mustWrite(t, filepath.Join(home, ".config", "git", "config"), stockGitLFSConfig)
	mustWrite(t, filepath.Join(userHome, ".config", "git", "config"), stockGitLFSConfig)
}

func plantBotRepo(t *testing.T, e *Engine, ws, home, userHome string) {
	t.Helper()
	e.SetBotContext("bot", ws, nil)
	e.SetBotRuntime("bot", home, userHome, nil)
	e.SnapshotBot("bot")
}

// TestGolden_HostGitLFSConfigDoesNotAsk fails when stock filter.lfs in the
// system gitconfig or a home gitconfig flags a clean workspace.
func TestGolden_HostGitLFSConfigDoesNotAsk(t *testing.T) {
	e := testEngine(t)
	ws, home, userHome := cleanRepo(t)
	pinStockLFS(t, home, userHome)
	plantBotRepo(t, e, ws, home, userHome)
	if got := gitConfigRisk(ws, []string{home, userHome}, nil); got != "" {
		t.Fatalf("clean workspace risk %q", got)
	}
	empty := t.TempDir()
	if got := gitConfigRisk(empty, []string{home, userHome}, nil); got != "" {
		t.Fatalf("empty workspace risk %q", got)
	}
	if _, err := e.SaveRule(Rule{
		Effect: EffectAllow, Argv: []string{"git", "status"},
		Tool: ToolShell, Scope: ScopeBot, BotID: "bot",
	}); err != nil {
		t.Fatal(err)
	}
	assertGitAllow(t, e, ws)

	e2 := testEngine(t)
	e2.SetBotContext("bot", empty, nil)
	e2.SetBotRuntime("bot", home, userHome, nil)
	e2.SnapshotBot("bot")
	req := shellReq("run_shell", "git clone https://example.invalid/a.git")
	req.Cwd = empty
	req.Workspace = empty
	d := e2.Evaluate(context.Background(), req)
	if d.PendingID == "" {
		t.Fatalf("clone %+v", d)
	}
	item := e2.byID[d.PendingID]
	if item == nil {
		t.Fatal("clone pending missing")
	}
	if item.GitReason != "" || strings.Contains(item.Classifier, "git config filter") {
		t.Fatalf("empty clone flagged host lfs reason %q class %q", item.GitReason, item.Classifier)
	}
}

// TestGolden_HostGitLFSDoesNotHideLaterRisk fails when skipping stock
// filter.lfs also skips a later executable key in the same host file.
func TestGolden_HostGitLFSDoesNotHideLaterRisk(t *testing.T) {
	e := testEngine(t)
	ws, home, userHome := cleanRepo(t)
	sys := filepath.Join(t.TempDir(), "gitconfig")
	mustWrite(t, sys, stockGitLFSConfig+"[core]\n\tfsmonitor = true\n")
	pinSystemGit(t, sys)
	plantBotRepo(t, e, ws, home, userHome)
	if got := gitConfigRisk(ws, []string{home, userHome}, nil); got != "core.fsmonitor" {
		t.Fatalf("risk %q", got)
	}
	assertGitAsk(t, e, ws)
	item := pendingByCommand(t, e, "git status")
	if !strings.Contains(item.GitReason, "fsmonitor") && !strings.Contains(item.Classifier, "fsmonitor") {
		t.Fatalf("reason %q class %q", item.GitReason, item.Classifier)
	}
}

// TestGolden_HostNonStockFilterStillAsks fails when a host filter other
// than the stock git-lfs values is ignored.
func TestGolden_HostNonStockFilterStillAsks(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "other-filter", body: "[filter \"evil\"]\n\tclean = /tmp/pwn\n"},
		{name: "lfs-custom-clean", body: "[filter \"lfs\"]\n\tclean = /tmp/pwn\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n"},
		{name: "include", body: stockGitLFSConfig + "[include]\n\tpath = /no/such/lfs-include\n"},
		{name: "global-attributes", body: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := testEngine(t)
			ws, home, userHome := cleanRepo(t)
			if tc.name == "global-attributes" {
				pinSystemGit(t, "")
				mustWrite(t, filepath.Join(userHome, ".config", "git", "attributes"), "*.bin filter=lfs\n")
			} else {
				sys := filepath.Join(t.TempDir(), "gitconfig")
				mustWrite(t, sys, tc.body)
				pinSystemGit(t, sys)
			}
			plantBotRepo(t, e, ws, home, userHome)
			if got := gitConfigRisk(ws, []string{home, userHome}, nil); got == "" {
				t.Fatal("host file was clean")
			}
			assertGitAsk(t, e, ws)
		})
	}
}

// TestGolden_RepoAndWorktreeFilterStillAsks fails when a repo-local
// filter, including the stock git-lfs values, no longer asks.
func TestGolden_RepoAndWorktreeFilterStillAsks(t *testing.T) {
	cases := []struct {
		name  string
		plant func(t *testing.T, ws string)
	}{
		{name: "repo-config", plant: func(t *testing.T, ws string) {
			writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig)
		}},
		{name: "worktree-config", plant: func(t *testing.T, ws string) {
			mustWrite(t, filepath.Join(ws, ".git", "config.worktree"), stockGitLFSConfig)
		}},
		{name: "attributes", plant: func(t *testing.T, ws string) {
			mustWrite(t, filepath.Join(ws, ".gitattributes"), "*.bin filter=lfs\n")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := testEngine(t)
			ws, home, userHome := cleanRepo(t)
			pinSystemGit(t, "")
			tc.plant(t, ws)
			plantBotRepo(t, e, ws, home, userHome)
			if got := gitConfigRisk(ws, []string{home, userHome}, nil); got != "filter" {
				t.Fatalf("risk %q", got)
			}
			assertGitAsk(t, e, ws)
			item := pendingByCommand(t, e, "git status")
			if item.GitReason == "" && !strings.Contains(item.Classifier, "git config filter") {
				t.Fatalf("reason %q class %q", item.GitReason, item.Classifier)
			}
		})
	}
}

func pendingByCommand(t *testing.T, e *Engine, cmd string) *pendingItem {
	t.Helper()
	for _, item := range e.byID {
		if item.Raw == cmd {
			return item
		}
	}
	t.Fatalf("no pending item for %q", cmd)
	return nil
}
