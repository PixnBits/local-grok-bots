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
		"git commit -am x",
		"git reset --hard",
		"git checkout -- .",
		"git clean -fd",
		"git restore .",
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

	// The eval harness sets model_may_allow. git add -A is medium,
	// eligible, and literal, so a model allow stands. That is this gate,
	// not a static allow.
	t.Run("model-allow-may-allow-on", func(t *testing.T) {
		dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		e.SetDecisionModel(dm, true)
		d := readonlyEval(e, ws, "git add -A")
		if d.Verdict != VerdictAllow || d.Actor != modelAuditSource || d.PendingID != "" {
			t.Fatalf("%+v", d)
		}
	})
}
