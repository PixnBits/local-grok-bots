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

// TestGolden_ConfigBOMIsScanned fails when a leading UTF-8 BOM hides a
// section header. The file is a temp system gitconfig.
func TestGolden_ConfigBOMIsScanned(t *testing.T) {
	e := testEngine(t)
	ws, home, userHome := cleanRepo(t)
	sys := filepath.Join(t.TempDir(), "gitconfig")
	mustWrite(t, sys, "\xef\xbb\xbf[core] fsmonitor = /tmp/evil\n")
	pinSystemGit(t, sys)
	plantBotRepo(t, e, ws, home, userHome)
	if got := gitConfigRisk(ws, []string{home, userHome}, nil); got != "core.fsmonitor" {
		t.Fatalf("risk %q", got)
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

// TestGolden_InlineHeaderRemainderIsScanned fails when a git config
// section header drops keys or a later section written on the same line.
// A comment after ] stays quiet. Stock host filter.lfs values stay quiet
// on that same line. Any other inline value, including core.fsmonitor,
// still asks. The files are temp paths only.
func TestGolden_InlineHeaderRemainderIsScanned(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
		dest string
	}{
		{name: "host-inline-stock-clean", body: "[filter \"lfs\"] clean = git-lfs clean -- %f\n", want: "", dest: "system"},
		{name: "host-inline-stock-quoted", body: "[filter \"lfs\"] clean = \"git-lfs clean -- %f\"\n", want: "", dest: "system"},
		{name: "host-inline-stock-comment", body: "[filter \"lfs\"] clean = git-lfs clean -- %f # note\n", want: "", dest: "system"},
		{name: "host-inline-hash-comment", body: "[filter \"lfs\"] # stock stays\n", want: "", dest: "system"},
		{name: "host-inline-semi-comment", body: "[filter \"lfs\"] ; stock stays\n", want: "", dest: "system"},
		{name: "host-inline-all-stock", body: "" +
			"[filter \"lfs\"] clean = git-lfs clean -- %f\n" +
			"[filter \"lfs\"] smudge = git-lfs smudge -- %f\n" +
			"[filter \"lfs\"] process = git-lfs filter-process\n" +
			"[filter \"lfs\"] required = true\n", want: "", dest: "system"},
		{name: "host-inline-evil-clean", body: "[filter \"lfs\"] clean = /tmp/evil-clean\n", want: "filter", dest: "system"},
		{name: "host-inline-filter-then-fsmonitor", body: "[filter \"lfs\"] [core] fsmonitor = /tmp/evil\n", want: "core.fsmonitor", dest: "system"},
		{name: "host-inline-core-fsmonitor", body: "[core] fsmonitor = /tmp/evil\n", want: "core.fsmonitor", dest: "system"},
		{name: "host-inline-crlf-fsmonitor", body: "[core] fsmonitor = /tmp/evil\r\n", want: "core.fsmonitor", dest: "system"},
		{name: "host-uppercase-fsmonitor", body: "[CORE] FSMONITOR = /tmp/evil\n", want: "core.fsmonitor", dest: "system"},
		{name: "home-inline-core-fsmonitor", body: "[core] fsmonitor = /tmp/evil\n", want: "core.fsmonitor", dest: "home"},
		{name: "host-inline-include", body: "[include] path = /no/such/lfs-include\n", want: "include", dest: "system"},
		{name: "repo-inline-core-fsmonitor", body: "[core]\n\trepositoryformatversion = 0\n[core] fsmonitor = /tmp/evil\n", want: "core.fsmonitor", dest: "repo"},
		{name: "repo-inline-stock-filter", body: "[core]\n\trepositoryformatversion = 0\n[filter \"lfs\"] clean = git-lfs clean -- %f\n", want: "filter", dest: "repo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := testEngine(t)
			ws, home, userHome := cleanRepo(t)
			pinSystemGit(t, "")
			switch tc.dest {
			case "system":
				sys := filepath.Join(t.TempDir(), "gitconfig")
				mustWrite(t, sys, tc.body)
				pinSystemGit(t, sys)
			case "home":
				mustWrite(t, filepath.Join(userHome, ".gitconfig"), tc.body)
			case "repo":
				writeGit(t, ws, tc.body)
			default:
				t.Fatalf("dest %q", tc.dest)
			}
			plantBotRepo(t, e, ws, home, userHome)
			got := gitConfigRisk(ws, []string{home, userHome}, nil)
			if got != tc.want {
				t.Fatalf("risk %q want %q", got, tc.want)
			}
			if tc.want != "" {
				assertGitAsk(t, e, ws)
			}
		})
	}
}
