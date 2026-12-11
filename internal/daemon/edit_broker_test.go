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

func TestEditFileUsesBrokerLikeShellWrite(t *testing.T) {
	app := newApp(t, "", nil)
	app.editPol(func(p *policy.Policy) { p.Broker = "hook" })
	bot, err := app.st.CreateBot("Ada", "help", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := app.dispatchTool(ctx, bot, "write_file", map[string]any{
		"path": "notes/a.txt", "content": "one",
	}); err != nil {
		t.Fatalf("write_file %v", err)
	}
	args := map[string]any{"path": "notes/a.txt", "old_string": "one", "new_string": "two"}
	out, err := app.dispatchTool(ctx, bot, "edit_file", args)
	if err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("edit out %q err %v", out, err)
	}
	got, err := os.ReadFile(filepath.Join(app.botWorkspace(bot.ID), "notes", "a.txt"))
	if err != nil || string(got) != "one" {
		t.Fatalf("file %q %v", got, err)
	}
	pending := app.broker.ListPending()
	if len(pending) != 1 || pending[0].Tool != "edit_file" {
		t.Fatalf("pending %+v", pending)
	}
	audit, err := os.ReadFile(filepath.Join(app.cfg.DataDir, "permbroker", "audit.jsonl"))
	if err != nil || !strings.Contains(string(audit), `"tool":"edit_file"`) {
		t.Fatalf("audit %v %s", err, audit)
	}
	for _, path := range []string{".bashrc", ".git/hooks/pre-commit", ".git/config"} {
		shellCmd := "printf x > '" + path + "'"
		_, shellErr := app.execTool(ctx, bot, "run_shell", map[string]any{"command": shellCmd})
		_, editErr := app.execTool(ctx, bot, "edit_file", map[string]any{
			"path": path, "old_string": "a", "new_string": "b",
		})
		if brokerWait(shellErr) != brokerWait(editErr) {
			t.Fatalf("%s shell %v edit %v", path, shellErr, editErr)
		}
		if _, statErr := os.Stat(filepath.Join(app.botWorkspace(bot.ID), path)); !os.IsNotExist(statErr) {
			t.Fatalf("%s was written: %v", path, statErr)
		}
	}
	var card permbroker.Pending
	found := false
	for _, p := range app.broker.ListPending() {
		if p.Tool == "edit_file" && strings.Contains(p.Command, "notes/a.txt") {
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
	if _, err := app.dispatchTool(ctx, bot, "edit_file", args); err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("retry consumed the once-token: %v", err)
	}
	if got, err = os.ReadFile(filepath.Join(app.botWorkspace(bot.ID), "notes", "a.txt")); err != nil || string(got) != "one" {
		t.Fatalf("retry wrote %q %v", got, err)
	}
	raw, err := json.Marshal(map[string]string{
		"path": "notes/a.txt", "old_string": "one", "new_string": "two",
	})
	if err != nil {
		t.Fatal(err)
	}
	resumed := app.broker.ResumeEval(ctx, permbroker.Request{
		BotID: card.BotID, SessionID: card.SessionID, RunID: card.RunID, TaskID: card.TaskID,
		Cwd: card.Cwd, Workspace: app.botWorkspace(bot.ID),
		ToolName: "edit_file", ToolInput: raw, Origin: permbroker.OriginNative,
	}, card.ID)
	if resumed.Verdict != permbroker.VerdictAllow {
		t.Fatalf("resume %+v", resumed)
	}
	app.armShellOnce(bot.ID, card.ID, "edit_file:"+args["path"].(string), card.Cwd)
	out, err = app.execTool(withShellOnceID(ctx, card.ID), bot, "edit_file", args)
	if err != nil || !strings.Contains(out, `"replacements":1`) {
		t.Fatalf("resumed edit %v %s", err, out)
	}
	got, err = os.ReadFile(filepath.Join(app.botWorkspace(bot.ID), "notes", "a.txt"))
	if err != nil || string(got) != "two" {
		t.Fatalf("after resume %q %v", got, err)
	}
}

func brokerWait(err error) string {
	if err == nil {
		return "allow"
	}
	if strings.Contains(err.Error(), "pending approval") {
		return "ask"
	}
	return "deny:" + err.Error()
}
