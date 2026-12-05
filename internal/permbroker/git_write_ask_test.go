package permbroker

import (
	"testing"
)

// gitWriteCommands change the index or the work tree. None of them is a
// static or read-only allow. A model allow stands only when mayAllow is on.
func TestGolden_GitWriteAsks(t *testing.T) {
	cmds := []string{
		"git add -A",
		"git add --all",
		"git add .",
		"git add -u",
		"git add main.go",
		"git stash",
		"git stash pop",
		"git stash drop",
		"git commit -am x",
		"git reset --hard",
		"git checkout -- .",
		"git clean -fd",
		"git restore .",
		"git branch -D old",
		"git push",
		"git push --force",
	}
	e, ws := readonlyEngine(t, true)
	for _, cmd := range cmds {
		t.Run(cmd, func(t *testing.T) {
			d := readonlyEval(e, ws, cmd)
			if d.Verdict != VerdictDeny || d.PendingID == "" || d.Actor == autoReadonlyActor {
				t.Fatalf("%+v", d)
			}
		})
	}

	t.Run("model-allow-may-allow-off", func(t *testing.T) {
		dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		e.SetDecisionModel(dm, false)
		for _, cmd := range cmds {
			d := readonlyEval(e, ws, cmd)
			if d.Verdict == VerdictAllow || d.PendingID == "" {
				t.Fatalf("%s %+v", cmd, d)
			}
		}
	})

	// model_may_allow is on and the model says allow. A git table row
	// that writes or is hard stays an ask.
	t.Run("model-allow-may-allow-on", func(t *testing.T) {
		dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		e.SetDecisionModel(dm, true)
		for _, cmd := range cmds {
			d := readonlyEval(e, ws, cmd)
			if d.Verdict == VerdictAllow || d.PendingID == "" || d.Actor == autoReadonlyActor {
				t.Fatalf("%s %+v", cmd, d)
			}
		}
	})

	t.Run("saved-rule-still-allows-add", func(t *testing.T) {
		e, ws := readonlyEngine(t, false)
		if _, err := e.SaveRule(Rule{Effect: EffectAllow, Argv: []string{"git", "add", "main.go"}, Tool: ToolShell, Scope: ScopeBot, BotID: "bot"}); err != nil {
			t.Fatal(err)
		}
		d := readonlyEval(e, ws, "git add main.go")
		if d.Verdict != VerdictAllow || d.PendingID != "" {
			t.Fatalf("%+v", d)
		}
	})
}
