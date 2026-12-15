package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
	"github.com/PixnBits/local-grok-bots/internal/policy"
)

func TestEditFileHookPathIgnoresShellCwd(t *testing.T) {
	app := newApp(t, "", nil)
	app.editPol(func(p *policy.Policy) { p.Broker = "hook" })
	bot, err := app.st.CreateBot("Ada", "help", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	ws := app.botWorkspace(bot.ID)
	if err := os.MkdirAll(filepath.Join(ws, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "sub2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".git/hooks", filepath.Join(ws, "d")); err != nil {
		t.Fatal(err)
	}
	app.shellCwdMu.Lock()
	if app.shellCwd == nil {
		app.shellCwd = map[string]string{}
	}
	app.shellCwd[bot.ID] = filepath.Join(ws, "sub2")
	app.shellCwdMu.Unlock()
	for _, ceil := range []permbroker.Level{permbroker.LevelLow, permbroker.LevelMedium, permbroker.LevelHigh} {
		t.Run(string(ceil), func(t *testing.T) {
			app.editPol(func(p *policy.Policy) {
				p.Broker = "hook"
				p.AllowCeilings = map[string]permbroker.Level{bot.ID: ceil}
			})
			ctx := context.Background()
			_, err := app.dispatchTool(ctx, bot, "edit_file", map[string]any{
				"path": "d/pre-commit", "old_string": "a", "new_string": "b",
			})
			if brokerWait(err) != "deny:hook path changes are never allowed" {
				t.Fatalf("edit %v", err)
			}
			_, err = app.dispatchTool(ctx, bot, "write_file", map[string]any{
				"path": "d/pre-commit", "content": "x",
			})
			if brokerWait(err) != "deny:hook path changes are never allowed" {
				t.Fatalf("write %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(ws, ".git", "hooks", "pre-commit")); !os.IsNotExist(statErr) {
				t.Fatalf("hook was written: %v", statErr)
			}
		})
	}
}

func plantWorkspaceFile(t *testing.T, app *App, botID, rel, content string) {
	t.Helper()
	path := filepath.Join(app.botWorkspace(botID), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWriteFileUsesBrokerLikeShellWrite(t *testing.T) {
	app := newApp(t, "", nil)
	app.editPol(func(p *policy.Policy) { p.Broker = "hook" })
	bot, err := app.st.CreateBot("Ada", "help", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ws := app.botWorkspace(bot.ID)
	args := map[string]any{"path": "notes/a.txt", "content": "one"}
	out, err := app.dispatchTool(ctx, bot, "write_file", args)
	if err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("write out %q err %v", out, err)
	}
	if _, statErr := os.Stat(filepath.Join(ws, "notes", "a.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("write_file ran before approve: %v", statErr)
	}
	pending := app.broker.ListPending()
	if len(pending) != 1 || pending[0].Tool != "write_file" {
		t.Fatalf("pending %+v", pending)
	}
	audit, err := os.ReadFile(filepath.Join(app.cfg.DataDir, "permbroker", "audit.jsonl"))
	if err != nil || !strings.Contains(string(audit), `"tool":"write_file"`) {
		t.Fatalf("audit %v %s", err, audit)
	}
	for _, path := range []string{".bashrc", ".git/hooks/pre-commit", ".git/config"} {
		shellCmd := "printf x > '" + path + "'"
		_, shellErr := app.execTool(ctx, bot, "run_shell", map[string]any{"command": shellCmd})
		_, writeErr := app.execTool(ctx, bot, "write_file", map[string]any{
			"path": path, "content": "pwn",
		})
		if brokerWait(shellErr) != brokerWait(writeErr) {
			t.Fatalf("%s shell %v write %v", path, shellErr, writeErr)
		}
		if _, statErr := os.Stat(filepath.Join(ws, path)); !os.IsNotExist(statErr) {
			t.Fatalf("%s was written: %v", path, statErr)
		}
	}
	var card permbroker.Pending
	found := false
	for _, p := range app.broker.ListPending() {
		if p.Tool == "write_file" && strings.Contains(p.Command, "notes/a.txt") {
			card = p
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("notes card missing in %+v", app.broker.ListPending())
	}
	if err := app.broker.Decide(card.ID, "approve", permbroker.ScopeOnce); err != nil {
		t.Fatal(err)
	}
	out, err = app.dispatchTool(ctx, bot, "write_file", args)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("approved write %v %s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(ws, "notes", "a.txt"))
	if err != nil || string(got) != "one" {
		t.Fatalf("after approve %q %v", got, err)
	}
	out, err = app.dispatchTool(ctx, bot, "write_file", args)
	if err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("second write reused the once-token: %v %s", err, out)
	}

	// A different payload on the same path does not take the notes approval.
	other := map[string]any{"path": "notes/a.txt", "content": "other"}
	if _, err := app.dispatchTool(ctx, bot, "write_file", other); err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("other payload took the token: %v", err)
	}
	got, err = os.ReadFile(filepath.Join(ws, "notes", "a.txt"))
	if err != nil || string(got) != "one" {
		t.Fatalf("other payload wrote %q %v", got, err)
	}

	runCtx := withRunID(ctx, "run-write")
	bArgs := map[string]any{"path": "notes/b.txt", "content": "one"}
	_, err = app.dispatchTool(runCtx, bot, "write_file", bArgs)
	wait, ok := err.(*approvalWaitError)
	if !ok || wait.PendingID == "" {
		t.Fatalf("run write err %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(ws, "notes", "b.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("run write wrote: %v", statErr)
	}
	if err := app.broker.Decide(wait.PendingID, "approve", permbroker.ScopeOnce); err != nil {
		t.Fatal(err)
	}
	if _, err := app.dispatchTool(runCtx, bot, "write_file", bArgs); err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("run retry consumed the once-token: %v", err)
	}
	raw, err := json.Marshal(map[string]string{"path": "notes/b.txt", "content": "one"})
	if err != nil {
		t.Fatal(err)
	}
	resumed := app.broker.ResumeEval(runCtx, permbroker.Request{
		BotID: bot.ID, SessionID: wait.SessionID, RunID: "run-write", TaskID: wait.TaskID,
		Cwd: wait.Cwd, Workspace: ws,
		ToolName: "write_file", ToolInput: raw, Origin: permbroker.OriginNative,
	}, wait.PendingID)
	if resumed.Verdict != permbroker.VerdictAllow {
		t.Fatalf("resume %+v", resumed)
	}
	app.armShellOnce(bot.ID, wait.PendingID, "write_file:"+bArgs["path"].(string), wait.Cwd)
	out, err = app.execTool(withShellOnceID(runCtx, wait.PendingID), bot, "write_file", bArgs)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("resumed write %v %s", err, out)
	}
	got, err = os.ReadFile(filepath.Join(ws, "notes", "b.txt"))
	if err != nil || string(got) != "one" {
		t.Fatalf("after resume %q %v", got, err)
	}
	otherPath := map[string]any{"path": "notes/c.txt", "content": "nope"}
	if _, err := app.execTool(withShellOnceID(runCtx, wait.PendingID), bot, "write_file", otherPath); err == nil {
		t.Fatal("different path ran on the write once-token")
	}
	if _, statErr := os.Stat(filepath.Join(ws, "notes", "c.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("different path was written: %v", statErr)
	}
}

func TestDeleteFileUsesBrokerLikeShellRm(t *testing.T) {
	app := newApp(t, "", nil)
	app.editPol(func(p *policy.Policy) { p.Broker = "hook" })
	bot, err := app.st.CreateBot("Ada", "help", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ws := app.botWorkspace(bot.ID)
	plantWorkspaceFile(t, app, bot.ID, "notes/a.txt", "one")
	args := map[string]any{"path": "notes/a.txt"}
	out, err := app.dispatchTool(ctx, bot, "delete_file", args)
	if err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("delete out %q err %v", out, err)
	}
	got, err := os.ReadFile(filepath.Join(ws, "notes", "a.txt"))
	if err != nil || string(got) != "one" {
		t.Fatalf("delete ran before approve %q %v", got, err)
	}
	pending := app.broker.ListPending()
	if len(pending) != 1 || pending[0].Tool != "delete_file" {
		t.Fatalf("pending %+v", pending)
	}
	if err := app.broker.Decide(pending[0].ID, "approve", permbroker.ScopeOnce); err != nil {
		t.Fatal(err)
	}
	out, err = app.dispatchTool(ctx, bot, "delete_file", args)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("approved delete %v %s", err, out)
	}
	if _, statErr := os.Stat(filepath.Join(ws, "notes", "a.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("file still present: %v", statErr)
	}

	plantWorkspaceFile(t, app, bot.ID, "notes/b.txt", "one")
	runCtx := withRunID(ctx, "run-delete")
	bArgs := map[string]any{"path": "notes/b.txt"}
	_, err = app.dispatchTool(runCtx, bot, "delete_file", bArgs)
	wait, ok := err.(*approvalWaitError)
	if !ok || wait.PendingID == "" {
		t.Fatalf("run delete err %v", err)
	}
	if err := app.broker.Decide(wait.PendingID, "approve", permbroker.ScopeOnce); err != nil {
		t.Fatal(err)
	}
	if _, err := app.dispatchTool(runCtx, bot, "delete_file", bArgs); err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("run retry consumed the once-token: %v", err)
	}
	raw, err := json.Marshal(map[string]string{"path": "notes/b.txt"})
	if err != nil {
		t.Fatal(err)
	}
	resumed := app.broker.ResumeEval(runCtx, permbroker.Request{
		BotID: bot.ID, SessionID: wait.SessionID, RunID: "run-delete", TaskID: wait.TaskID,
		Cwd: wait.Cwd, Workspace: ws,
		ToolName: "delete_file", ToolInput: raw, Origin: permbroker.OriginNative,
	}, wait.PendingID)
	if resumed.Verdict != permbroker.VerdictAllow {
		t.Fatalf("resume %+v", resumed)
	}
	plantWorkspaceFile(t, app, bot.ID, "notes/c.txt", "keep")
	app.armShellOnce(bot.ID, wait.PendingID, "delete_file:"+bArgs["path"].(string), wait.Cwd)
	if _, err := app.execTool(withShellOnceID(runCtx, wait.PendingID), bot, "delete_file", map[string]any{"path": "notes/c.txt"}); err == nil {
		t.Fatal("different path ran on the delete once-token")
	}
	if _, err := os.Stat(filepath.Join(ws, "notes", "c.txt")); err != nil {
		t.Fatalf("different path was deleted: %v", err)
	}
	out, err = app.execTool(withShellOnceID(runCtx, wait.PendingID), bot, "delete_file", bArgs)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("resumed delete %v %s", err, out)
	}
	if _, statErr := os.Stat(filepath.Join(ws, "notes", "b.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("b.txt still present: %v", statErr)
	}
}
