package daemon

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

// TestGolden_MediumGitRiskApproveResumesOnce fails if a human-approved
// medium GitRisk command does not run, or if that approval can run it again.
func TestGolden_MediumGitRiskApproveResumesOnce(t *testing.T) {
	skipIfHostRootLooksLikeNobody(t)
	const cmd = "git add note.txt"
	r, _ := newResumeRig(t, "", cmd, "continued after git add", nil)
	res, b := do(t, "PATCH", r.srv.URL+"/api/bots/"+r.bot.ID, map[string]any{"grants": []string{"git"}}, r.token)
	if res.StatusCode != 200 {
		t.Fatalf("grant %d %s", res.StatusCode, b)
	}
	ws := r.app.botWorkspace(r.bot.ID)
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	gitIsolated(t, ws, "init")
	if err := os.WriteFile(filepath.Join(ws, "note.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// *.bin does not match note.txt, so the jail git add can succeed.
	// The attribute is still a repo-local filter and must ask.
	if err := os.WriteFile(filepath.Join(ws, ".gitattributes"), []byte("*.bin filter=lfs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	r.app.broker.SetBotContext(r.bot.ID, ws, nil)
	r.app.broker.EnsureBotHomes(r.bot.ID, filepath.Join(filepath.Dir(r.app.ws), "cli", r.bot.ID, "home"), userHome)
	res, b = do(t, "POST", r.srv.URL+"/api/permbroker/bots/"+r.bot.ID+"/git-baseline", map[string]any{}, r.token)
	if res.StatusCode != 200 {
		t.Fatalf("rebaseline %d %s", res.StatusCode, b)
	}
	r.post("go")
	card := r.waitCard()
	if card.Level != string(permbroker.LevelMedium) || card.Tool != "shell" {
		t.Fatalf("card %+v", card)
	}
	res, b = do(t, "GET", r.srv.URL+"/api/permbroker/pending", nil, r.token)
	if res.StatusCode != 200 {
		t.Fatalf("pending %d %s", res.StatusCode, b)
	}
	var listed struct {
		Pending []struct {
			ID        string `json:"id"`
			GitReason string `json:"git_reason"`
		} `json:"pending"`
	}
	decodeJSON(t, b, &listed)
	reason := ""
	for _, item := range listed.Pending {
		if item.ID == card.ID {
			reason = item.GitReason
		}
	}
	if !strings.Contains(strings.ToLower(reason), "filter") {
		t.Fatalf("git reason %q", reason)
	}
	ck, kind := r.app.readCheckpoint(card.ID)
	if kind != "" || ck.State != ckOpen {
		t.Fatalf("checkpoint %s %+v", kind, ck.State)
	}
	res, b = r.decide(card.ID, "approve", "once")
	if res.StatusCode != 200 {
		t.Fatalf("approve %d %s", res.StatusCode, b)
	}
	waitIdle(t, r.srv.URL, r.bot.ID, r.token)
	got := waitRunStatus(t, r.app, r.bot.ID, "done")
	if got.LastRunStatus != "done" {
		t.Fatalf("run %s %q", got.LastRunStatus, got.LastRunError)
	}
	if shellOKCount(t, r.app, r.bot.ID) != 1 {
		t.Fatalf("shell ok %d\n%s", shellOKCount(t, r.app, r.bot.ID), shellEndDetail(t, r.app, r.bot.ID))
	}
	if !strings.Contains(gitIsolatedOut(t, ws, "diff", "--cached", "--name-only"), "note.txt") {
		t.Fatal("git add did not stage note.txt")
	}
	raw, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatal(err)
	}
	again := permbroker.Request{
		BotID: ck.BotID, SessionID: ck.SessionID, RunID: ck.RunID, TaskID: ck.TaskID,
		Cwd: ck.Cwd, Workspace: ws, ToolName: ck.ToolName, ToolInput: raw,
		Origin: permbroker.OriginNative,
	}
	if d := r.app.broker.ResumeEval(context.Background(), again, card.ID); d.Verdict == permbroker.VerdictAllow {
		t.Fatalf("second resume %+v", d)
	}
	if d := r.app.broker.Evaluate(context.Background(), again); d.Verdict == permbroker.VerdictAllow {
		t.Fatalf("plain retry %+v", d)
	}
	if shellOKCount(t, r.app, r.bot.ID) != 1 {
		t.Fatalf("retry ran the shell\n%s", shellEndDetail(t, r.app, r.bot.ID))
	}
}

func gitIsolated(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := gitIsolatedCmd(dir, args...); err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func gitIsolatedOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitIsolatedCmd(dir, args...)
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func gitIsolatedCmd(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = []string{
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
	out, err := cmd.CombinedOutput()
	return string(out), err
}
