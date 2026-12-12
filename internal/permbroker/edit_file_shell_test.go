package permbroker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEditFileMatchesShellWriteVerdict fails if edit_file does not get the
// same allow, ask, or never-allow outcome as a shell write of that path.
func TestEditFileMatchesShellWriteVerdict(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".bashrc"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "notes.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []string{
		"notes.txt",
		".bashrc",
		".git/config",
		".git/hooks/pre-commit",
	}
	for _, path := range cases {
		t.Run(path, func(t *testing.T) {
			shell := shellWriteVerdict(t, ws, path)
			edit := editFileVerdict(t, ws, path)
			if shell.Verdict != edit.Verdict || shell.Level != edit.Level || shell.Actor != edit.Actor || (shell.PendingID == "") != (edit.PendingID == "") {
				t.Fatalf("shell %+v edit %+v", shell, edit)
			}
			if shell.PendingID == "" && edit.PendingID == "" && shell.Reason != edit.Reason {
				t.Fatalf("reason shell %q edit %q", shell.Reason, edit.Reason)
			}
		})
	}
}

func shellWriteVerdict(t *testing.T, ws, path string) Decision {
	t.Helper()
	e := testEngine(t)
	e.SetAllowCeilings("hook", map[string]Level{ceilingBot: LevelCritical})
	e.SetBotContext(ceilingBot, ws, nil)
	cmd := "printf x > " + "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
	req := bashReq(ceilingBot, "sess", "task", ws, cmd)
	req.Workspace = ws
	req.Origin = OriginNative
	return e.Evaluate(context.Background(), req)
}

func editFileVerdict(t *testing.T, ws, path string) Decision {
	t.Helper()
	e := testEngine(t)
	e.SetAllowCeilings("hook", map[string]Level{ceilingBot: LevelCritical})
	e.SetBotContext(ceilingBot, ws, nil)
	raw, err := json.Marshal(map[string]string{
		"path": path, "old_string": "a", "new_string": "b",
	})
	if err != nil {
		t.Fatal(err)
	}
	return e.Evaluate(context.Background(), Request{
		BotID: ceilingBot, SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: ws, Workspace: ws, ToolName: "edit_file", ToolInput: raw,
		Origin: OriginNative,
	})
}
