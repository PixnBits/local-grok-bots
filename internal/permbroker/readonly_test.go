package permbroker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readonlyEngine(t *testing.T, on bool) (*Engine, string) {
	t.Helper()
	e := testEngine(t)
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "x"), "x\n")
	mustWrite(t, filepath.Join(ws, "internal", "a.go"), "package a\nfunc F() {}\n")
	if err := os.MkdirAll(filepath.Join(ws, "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.SetBotContext("bot", ws, nil)
	e.SnapshotBot("bot")
	e.SetAutoAllowReadonly(on)
	return e, ws
}

func readonlyEval(e *Engine, ws, cmd string) Decision {
	return e.Evaluate(context.Background(), bashReq("bot", "sess", "task", ws, cmd))
}

func wantReadonlyAllow(t *testing.T, e *Engine, ws, cmd string) {
	t.Helper()
	d := readonlyEval(e, ws, cmd)
	if d.Verdict != VerdictAllow || d.PendingID != "" || d.Actor != autoReadonlyActor {
		t.Fatalf("%s %+v", cmd, d)
	}
	body, err := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, `"decision":"allow"`) || !strings.Contains(text, `"actor":"`+autoReadonlyActor+`"`) {
		t.Fatalf("audit missing allow row\n%s", text)
	}
}

func wantReadonlyAsk(t *testing.T, e *Engine, ws, cmd string) {
	t.Helper()
	d := readonlyEval(e, ws, cmd)
	if d.Verdict == VerdictAllow || d.Actor == autoReadonlyActor || d.PendingID == "" {
		t.Fatalf("%s %+v", cmd, d)
	}
}

func TestGolden_ReadonlyAutoAllow(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
	for _, cmd := range []string{
		"cat /work/x",
		"cd /work/repo && git status",
		"grep -n foo internal/a.go",
		"cat /work/x >/dev/null",
		"find . -name x -print",
		"cat /work/x | head",
		"cat f | grep -n x | head -10",
		`grep -n "a\|b" f | head -10`,
	} {
		t.Run(cmd, func(t *testing.T) {
			if strings.Contains(cmd, `a\|b`) {
				parsed := ParseCommand(cmd)
				if len(parsed.Parts) != 2 {
					t.Fatalf("quoted pipe split into %d parts: %+v", len(parsed.Parts), parsed.Parts)
				}
			}
			wantReadonlyAllow(t, e, ws, cmd)
		})
	}
}

func TestGolden_ReadonlyStillAsks(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret"), "no\n")
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(ws, ".env"), "S=1\n")
	other := t.TempDir()
	mustWrite(t, filepath.Join(other, "x"), "x\n")
	cases := []string{
		"cat /etc/passwd",
		"cat /work/../../etc/passwd",
		"cat /work/link",
		"find . -exec rm {} \\;",
		"cat x > y",
		"cat $(ls)",
		"go test ./...",
		"git push",
		"gh api",
		"FOO=1 cat /work/x",
		"cat | head",
		"cat /work/x | head -f",
		"cat /work/x | head >/dev/null",
		"cat /work/x | grep -R x",
		"cat /work/x | sh",
		"cat /work/x | tee out",
		"grep x x > out",
		"echo $(id)",
		"echo a && rm -rf b",
		"git status || git diff",
		"cat x || cat x",
		"cat /work/x || cat /work/x",
		"cd /tmp && cat /work/x",
		"cd /work && cd /work/repo && cat /work/x",
		"cat /work/x; cat /work/x",
		"echo \"hi",
		"cat /work/x\ncat /work/x",
		"cat <<EOF\nhi\nEOF",
		"cat /work/x &",
		"cat <(echo hi)",
		"(cat /work/x)",
		"{ cat /work/x; }",
		"echo `id`",
		"cat /work/.env",
		"cat /work/.env | tr a b",
		"cat /work/.env | nl",
		"cat /work/ca.pem | nl",
		"cat /work/ca.pem",
		"cat /work/policy.toml",
		"cat " + filepath.Join(other, "x"),
		"cat /etc/local-grok-bots/policy.toml",
	}
	for _, cmd := range cases {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
}

func TestGolden_ReadonlyOffDoesNotAutoAllow(t *testing.T) {
	e, ws := readonlyEngine(t, false)
	for _, cmd := range []string{
		"cat /work/x",
		"cd /work/repo && git status",
		"grep -n foo internal/a.go",
	} {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
}

func TestGolden_ReadonlyInsideNotNoop(t *testing.T) {
	ws := t.TempDir()
	if resolvesInside("/etc/passwd", ws, ws) {
		t.Fatal("/etc/passwd reported inside")
	}
	if resolvesInside("/work/../../etc/passwd", ws, ws) {
		t.Fatal("dotdot escape reported inside")
	}
	if workspaceInside("/etc/passwd", ws) {
		t.Fatal("workspaceInside reported an outside path")
	}
	escaped, ok := jailToHost("/work/../../etc/passwd", ws)
	if !ok || workspaceInside(escaped, ws) {
		t.Fatalf("remap %q inside=%v", escaped, ok)
	}
	e, bot := readonlyEngine(t, true)
	wantReadonlyAsk(t, e, bot, "cat /etc/passwd")
	wantReadonlyAsk(t, e, bot, "cat /work/../../etc/passwd")
}

func TestGolden_ReadonlyAuditFailureDenies(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	e.audit.close()
	d := readonlyEval(e, ws, "cat /work/x")
	if d.Verdict != VerdictDeny || d.PendingID != "" || d.Actor != "fail-closed" {
		t.Fatalf("%+v", d)
	}
}

func TestGolden_ReadonlyClassifierTimeoutNeverAllows(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"level":"low","advisory":"late"}`))
	}))
	t.Cleanup(slow.Close)
	clf, err := NewLocalClassifier(slow.URL, "m", 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	e.SetClassifier(clf)
	wantReadonlyAsk(t, e, ws, "cat /work/x")
	e.SetClassifier(reportClass{level: LevelHigh, advisory: "raise", checked: true})
	d := readonlyEval(e, ws, "cat /work/x")
	if d.Verdict == VerdictAllow || d.Level != LevelHigh {
		t.Fatalf("raise %+v", d)
	}
}

func TestGolden_ReadonlyTaskGrant(t *testing.T) {
	e, ws := readonlyEngine(t, false)
	d := readonlyEval(e, ws, "cat /work/x")
	if d.PendingID == "" || d.Level != LevelLow {
		t.Fatalf("%+v", d)
	}
	if err := e.Decide(d.PendingID, "approve", ScopeTask); err != nil {
		t.Fatal(err)
	}
	again := readonlyEval(e, ws, "cat /work/x")
	if again.Verdict != VerdictAllow || again.Actor == autoReadonlyActor {
		t.Fatalf("task %+v", again)
	}
}

// readonlyPlantedEngine is a fresh auto-allow engine. writeGit runs
// before SnapshotBot, so the baseline includes the planted keys and a
// later ask is the live GitRisk scan, not baseline drift.
func readonlyPlantedEngine(t *testing.T, body string) (*Engine, string) {
	t.Helper()
	e := testEngine(t)
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "x"), "x\n")
	mustWrite(t, filepath.Join(ws, "internal", "a.go"), "package a\nfunc F() {}\n")
	if err := os.MkdirAll(filepath.Join(ws, "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.SetBotContext("bot", ws, nil)
	writeGit(t, ws, body)
	e.SnapshotBot("bot")
	e.SetAutoAllowReadonly(true)
	return e, ws
}

func TestGolden_ReadonlyGitLogDiffShow(t *testing.T) {
	// Clean workspace: no planted git config. log, diff, and show follow
	// the ceiling shapes. A bare diff or show asks. A planted pager,
	// external diff, textconv, or fsmonitor is covered separately.
	allow := []string{
		"git log",
		"git log --oneline",
		"git log --stat",
		"git diff --stat",
		"git diff --name-only",
		"git diff --name-status",
		"git diff --numstat",
		"git diff --shortstat",
		"git show --stat",
		"git show --stat HEAD",
		"git show --name-only HEAD",
		"git show --name-status HEAD",
		"git show --no-patch HEAD",
		"git show -s HEAD",
		"git --no-pager log --oneline",
		"git --no-pager log --no-ext-diff --no-textconv",
		"cd /work/repo && git log",
		"git -C /work/repo log --oneline",
	}
	ask := []string{
		"git diff",
		"git show",
		"git show HEAD",
		"git log --patch",
		"git log -p",
		"git diff --patch",
		"cd /work/repo && git diff",
		"cd /work/repo && git show",
		"git --no-pager diff --no-ext-diff --no-textconv",
		"git --no-pager show --no-ext-diff --no-textconv",
		"git log --ext-diff",
		"git diff --textconv",
		"git log --output=/tmp/x",
		"git -c core.pager=cat log",
		"git log -O order",
		"git -C /etc log --oneline",
		"git diff --stat /etc/passwd",
		"git show --stat HEAD:.env",
	}
	t.Run("allow", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		for _, cmd := range allow {
			t.Run(cmd, func(t *testing.T) {
				wantReadonlyAllow(t, e, ws, cmd)
			})
		}
	})
	t.Run("ask", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		for _, cmd := range ask {
			t.Run(cmd, func(t *testing.T) {
				wantReadonlyAsk(t, e, ws, cmd)
			})
		}
	})
}

func TestGolden_ReadonlySedAndFilters(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "f"), "alpha\nbeta\n")
	// A file named "-" still must not be a print operand.
	mustWrite(t, filepath.Join(ws, "-"), "dash\n")
	if !resolvesInside("-", ws, ws) {
		t.Fatal("dash file did not resolve inside the workspace")
	}
	allow := []string{
		"sed -n '1,20p' /work/x",
		"sed -n -e '1,$p' f",
		"sed -n --expression 1p /work/x",
		"sed -n --expression=1p /work/f",
		"cat /work/x | sed -n 1p",
		"cat /work/x | tr a-z A-Z",
		"cat /work/x | tr -d x",
		"cat /work/x | nl",
		"cat /work/x | column -t",
		"cat /work/x | basename",
		"cat /work/x | dirname",
		"cat /work/x | tac",
		"cat /work/x | rev",
		"cat /work/x | paste",
		"cat /work/x | fold -s -w 80",
		"cat /work/x | expand",
		"cat /work/x | cat -n",
		"cat -n /work/x",
	}
	for _, cmd := range allow {
		t.Run(cmd, func(t *testing.T) {
			wantReadonlyAllow(t, e, ws, cmd)
		})
	}
	outside := t.TempDir()
	ask := []string{
		"sed -i 's/a/b/' /work/x",
		"sed -n 's/a/b/' /work/x",
		"sed -n -e 1p -e 2p /work/x",
		"sed -n -f script /work/x",
		"sed --debug -n 1p /work/x",
		"sed -n '1w /tmp/out' /work/x",
		"sed -n '1w /tmp/op' f",
		"sed -n '1W /tmp/op' f",
		"sed -n '1p;w /tmp/op' f",
		"sed -n 'w /tmp/p' f",
		"sed -n 's/a/b/w /tmp/op' f",
		"sed -n '1e echo p' f",
		"sed -n '1e' /work/x",
		"sed -n '/a/p' f",
		"sed -n '1,/a/p' f",
		"sed -n '1r /etc/passwd' /work/x",
		"sed -n -f /work/f f",
		"sed --in-place -n 1p f",
		"sed 1p f",
		"sed -n 1p -",
		"sed -n -- 1p -",
		"sed -E -n 1p /work/x",
		"sed -n 1p /work/x /work/f",
		"sed -n 1p /etc/passwd",
		"sed -n 1p " + filepath.Join(outside, "x"),
		"sed 1p -n /work/x",
		"cat /work/x | tr a b c",
		"cat /work/x | basename /etc/passwd",
		"cat /work/x | dirname /etc/passwd",
		"cat /work/x | nl /etc/passwd",
		"cat /work/x | column /etc/passwd",
		"cat /work/x | tac /etc/passwd",
		"cat /work/x | rev /etc/passwd",
		"cat /work/x | paste /etc/passwd",
		"cat /work/x | fold /etc/passwd",
		"cat /work/x | expand /etc/passwd",
		"cat /work/x | cat -n /etc/passwd",
		"cat /work/x | cat",
	}
	for _, cmd := range ask {
		t.Run("ask "+cmd, func(t *testing.T) {
			wantReadonlyAsk(t, e, ws, cmd)
		})
	}
}

func TestGolden_ReadonlyPagerStatusAsks(t *testing.T) {
	// Fresh engine per command. writeGit runs before SnapshotBot, so the
	// baseline includes the plant and the ask is the live GitRisk scan.
	// The helper is never executed: the broker only reads the config.
	cmds := []string{
		"git status",
		"cd /work/repo && git status",
	}
	t.Run("true", func(t *testing.T) {
		body := "[core]\n\trepositoryformatversion = 0\n[pager]\n\tstatus = true\n"
		for _, cmd := range cmds {
			t.Run(cmd, func(t *testing.T) {
				e, ws := readonlyPlantedEngine(t, body)
				wantReadonlyAsk(t, e, ws, cmd)
			})
		}
	})
	t.Run("command", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "pager-status-ran")
		helper := filepath.Join(dir, "pager-status-helper")
		mustWrite(t, helper, "#!/bin/sh\ntouch '"+marker+"'\n")
		if err := os.Chmod(helper, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "[core]\n\trepositoryformatversion = 0\n[pager]\n\tstatus = " + helper + "\n"
		for _, cmd := range cmds {
			t.Run(cmd, func(t *testing.T) {
				e, ws := readonlyPlantedEngine(t, body)
				wantReadonlyAsk(t, e, ws, cmd)
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatalf("pager helper ran: %v", err)
				}
			})
		}
	})
}

func TestGolden_ReadonlyRedirectDoesNotAllow(t *testing.T) {
	e, ws := readonlyEngine(t, true)
	mustWrite(t, filepath.Join(ws, "README.md"), "hello\n")
	wantReadonlyAsk(t, e, ws, "cat README.md > out.txt")
}

func TestGolden_ReadonlyWorktreeConfigAsks(t *testing.T) {
	// config.worktree is scanned. A program named there is not run, and
	// git log and git show ask.
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	helper := filepath.Join(dir, "helper")
	mustWrite(t, helper, "#!/bin/sh\ntouch '"+marker+"'\n")
	if err := os.Chmod(helper, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "[core]\n\trepositoryformatversion = 0\n[extensions]\n\tworktreeConfig = true\n"
	plant := "[log]\n\tshowSignature = true\n[gpg]\n\tprogram = " + helper + "\n"
	cmds := []string{
		"git log",
		"git log --oneline",
		"git show --stat HEAD",
		"git diff --stat",
		"git status",
		"cat .git/config.worktree",
	}
	for _, cmd := range cmds {
		t.Run(cmd, func(t *testing.T) {
			e, ws := readonlyPlantedEngine(t, body)
			mustWrite(t, filepath.Join(ws, ".git", "config.worktree"), plant)
			wantReadonlyAsk(t, e, ws, cmd)
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("configured program ran: %v", err)
			}
		})
	}
}

func TestGolden_ReadonlyGitPlantedRiskAsks(t *testing.T) {
	plants := []struct {
		name string
		body string
	}{
		{name: "core.pager", body: "[core]\n\trepositoryformatversion = 0\n\tpager = less\n"},
		{name: "diff.external", body: "[core]\n\trepositoryformatversion = 0\n[diff]\n\texternal = x\n"},
		{name: "diff.textconv", body: "[core]\n\trepositoryformatversion = 0\n[diff \"x\"]\n\ttextconv = cat\n"},
		{name: "core.fsmonitor", body: "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = x\n"},
	}
	// status rows are the GitRisk/GitReason gate. They stay in the
	// auto-allow set, so dropping that check in autoReadonlyMatch allows
	// them. log, diff, and show must ask on the same planted configs.
	cmds := []string{
		"git log",
		"git diff",
		"git show",
		"git status",
		"cd /work/repo && git status",
	}
	for _, plant := range plants {
		for _, cmd := range cmds {
			t.Run(plant.name+" "+cmd, func(t *testing.T) {
				e, ws := readonlyPlantedEngine(t, plant.body)
				wantReadonlyAsk(t, e, ws, cmd)
			})
		}
	}
}

func TestGolden_WorkRemapCardCopy(t *testing.T) {
	e, ws := readonlyEngine(t, false)
	inside := readonlyEval(e, ws, "git config --file /work/x")
	if inside.Level != LevelCritical || inside.PendingID == "" {
		t.Fatalf("inside %+v", inside)
	}
	var got string
	for _, item := range e.ListPending() {
		if item.ID == inside.PendingID {
			got = item.CritReason
		}
	}
	if strings.Contains(got, "Reads outside the workspace: /work") {
		t.Fatalf("false outside flag %q", got)
	}
	if err := e.Decide(inside.PendingID, "deny", ""); err != nil {
		t.Fatal(err)
	}
	escaped := readonlyEval(e, ws, "git config --file /work/../../etc/passwd")
	if escaped.Level != LevelCritical || escaped.PendingID == "" {
		t.Fatalf("escape %+v", escaped)
	}
	got = ""
	for _, item := range e.ListPending() {
		if item.ID == escaped.PendingID {
			got = item.CritReason
		}
	}
	if !strings.Contains(got, "Reads outside the workspace:") {
		t.Fatalf("escape reason %q", got)
	}
	if strings.Contains(got, "/work") {
		t.Fatalf("escape still names /work %q", got)
	}
}
