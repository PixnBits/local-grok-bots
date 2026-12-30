package permbroker

import (
	"context"
	"testing"
)

// TestGolden_MediumGitRiskResumeIsOneShot fails if approving a native
// medium GitRisk ask stores a once-token. ResumeEval must allow once.
// A second ResumeEval and a plain retry must not allow.
func TestGolden_MediumGitRiskResumeIsOneShot(t *testing.T) {
	e := testEngine(t)
	ws, home, userHome := cleanRepo(t)
	pinSystemGit(t, "")
	writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig)
	plantBotRepo(t, e, ws, home, userHome)
	req := shellReq("run_shell", "git add note.txt")
	req.Origin = OriginNative
	req.Cwd = ws
	req.Workspace = ws
	first := e.Evaluate(context.Background(), req)
	if first.Verdict == VerdictAllow || first.PendingID == "" || first.Level != LevelMedium {
		t.Fatalf("%+v", first)
	}
	item := e.byID[first.PendingID]
	if item == nil || item.GitReason == "" {
		t.Fatalf("git reason missing %+v", item)
	}
	if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	if len(e.tokens) != 0 || len(e.binds) != 1 {
		t.Fatalf("tokens %d binds %d", len(e.tokens), len(e.binds))
	}
	if _, ok := e.binds[first.PendingID]; !ok {
		t.Fatal("resume bind missing")
	}
	plain := e.Evaluate(context.Background(), req)
	if plain.Verdict == VerdictAllow {
		t.Fatalf("plain retry %+v", plain)
	}
	allowed := e.ResumeEval(context.Background(), req, first.PendingID)
	if allowed.Verdict != VerdictAllow {
		t.Fatalf("resume %+v", allowed)
	}
	second := e.ResumeEval(context.Background(), req, first.PendingID)
	if second.Verdict == VerdictAllow {
		t.Fatalf("second resume %+v", second)
	}
	if len(e.binds) != 0 {
		t.Fatalf("bind survived %d", len(e.binds))
	}
}

// TestGolden_MediumWithoutGitRiskKeepsOnceToken fails if a medium command
// that is not a GitRisk ask is forced onto the one-shot resume bind.
// RunID is cleared because a run-scoped native once-token is reserved for
// ResumeEval. A direct call still takes that token on the next Evaluate.
func TestGolden_MediumWithoutGitRiskKeepsOnceToken(t *testing.T) {
	e := testEngine(t)
	ws, home, userHome := cleanRepo(t)
	pinSystemGit(t, "")
	plantBotRepo(t, e, ws, home, userHome)
	req := shellReq("run_shell", "git add note.txt")
	req.Origin = OriginNative
	req.RunID = ""
	req.Cwd = ws
	req.Workspace = ws
	first := e.Evaluate(context.Background(), req)
	if first.Verdict == VerdictAllow || first.PendingID == "" || first.Level != LevelMedium {
		t.Fatalf("%+v", first)
	}
	item := e.byID[first.PendingID]
	if item == nil || item.GitReason != "" {
		t.Fatalf("git reason %+v", item)
	}
	if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	if len(e.tokens) != 1 || len(e.binds) != 0 {
		t.Fatalf("tokens %d binds %d", len(e.tokens), len(e.binds))
	}
	allowed := e.Evaluate(context.Background(), req)
	if allowed.Verdict != VerdictAllow {
		t.Fatalf("plain retry %+v", allowed)
	}
	again := e.Evaluate(context.Background(), req)
	if again.Verdict == VerdictAllow {
		t.Fatalf("second plain retry %+v", again)
	}
}
