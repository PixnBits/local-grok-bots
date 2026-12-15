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
	return nativeFileVerdict(t, ws, "edit_file", map[string]string{
		"path": path, "old_string": "a", "new_string": "b",
	})
}

func TestWriteFileMatchesShellWriteVerdict(t *testing.T) {
	ws := fileToolWorkspace(t)
	for _, path := range []string{"notes.txt", ".bashrc", ".git/config", ".git/hooks/pre-commit"} {
		t.Run(path, func(t *testing.T) {
			assertSameFileVerdict(t, shellWriteVerdict(t, ws, path), nativeFileVerdict(t, ws, "write_file", map[string]string{
				"path": path, "content": "x",
			}))
		})
	}
}

func TestDeleteFileMatchesShellRmVerdict(t *testing.T) {
	ws := fileToolWorkspace(t)
	for _, path := range []string{"notes.txt", ".bashrc", ".git/config", ".git/hooks/pre-commit"} {
		t.Run(path, func(t *testing.T) {
			assertSameFileVerdict(t, shellRmVerdict(t, ws, path), nativeFileVerdict(t, ws, "delete_file", map[string]string{
				"path": path,
			}))
		})
	}
}

func fileToolWorkspace(t *testing.T) string {
	t.Helper()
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
	return ws
}

func shellRmVerdict(t *testing.T, ws, path string) Decision {
	t.Helper()
	e := testEngine(t)
	e.SetAllowCeilings("hook", map[string]Level{ceilingBot: LevelCritical})
	e.SetBotContext(ceilingBot, ws, nil)
	cmd := "rm -- " + "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
	req := bashReq(ceilingBot, "sess", "task", ws, cmd)
	req.Workspace = ws
	req.Origin = OriginNative
	return e.Evaluate(context.Background(), req)
}

func nativeFileVerdict(t *testing.T, ws, tool string, body map[string]string) Decision {
	t.Helper()
	e := testEngine(t)
	e.SetAllowCeilings("hook", map[string]Level{ceilingBot: LevelCritical})
	e.SetBotContext(ceilingBot, ws, nil)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return e.Evaluate(context.Background(), Request{
		BotID: ceilingBot, SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: ws, Workspace: ws, ToolName: tool, ToolInput: raw,
		Origin: OriginNative,
	})
}

func assertSameFileVerdict(t *testing.T, shell, file Decision) {
	t.Helper()
	if shell.Verdict != file.Verdict || shell.Level != file.Level || shell.Actor != file.Actor || (shell.PendingID == "") != (file.PendingID == "") {
		t.Fatalf("shell %+v file %+v", shell, file)
	}
	if shell.PendingID == "" && file.PendingID == "" && shell.Reason != file.Reason {
		t.Fatalf("reason shell %q file %q", shell.Reason, file.Reason)
	}
}
