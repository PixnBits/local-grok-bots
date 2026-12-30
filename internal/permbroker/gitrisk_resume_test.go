package permbroker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func plantRiskyRepo(t *testing.T, e *Engine) (ws, home, userHome string) {
	t.Helper()
	ws, home, userHome = cleanRepo(t)
	pinSystemGit(t, "")
	writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig)
	plantBotRepo(t, e, ws, home, userHome)
	return ws, home, userHome
}

func askMediumGitRisk(t *testing.T, e *Engine, ws string) (Request, string) {
	t.Helper()
	req := shellReq("run_shell", "git add note.txt")
	req.Origin = OriginNative
	req.Cwd = ws
	req.Workspace = ws
	first := e.Evaluate(context.Background(), req)
	if first.Verdict == VerdictAllow || first.PendingID == "" || first.Level != LevelMedium {
		t.Fatalf("ask %+v", first)
	}
	return req, first.PendingID
}

func approveMediumGitRisk(t *testing.T, e *Engine, ws string) (Request, string) {
	t.Helper()
	req, id := askMediumGitRisk(t, e, ws)
	if err := e.Decide(id, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	if len(e.tokens) != 0 || len(e.binds) != 1 {
		t.Fatalf("tokens %d binds %d", len(e.tokens), len(e.binds))
	}
	return req, id
}

// TestGolden_GitRiskResumeRefusesRepoFsmonitor fails when an approved
// git add still resumes after core.fsmonitor appears in the repo config.
func TestGolden_GitRiskResumeRefusesRepoFsmonitor(t *testing.T) {
	e := testEngine(t)
	ws, _, _ := plantRiskyRepo(t, e)
	req, id := approveMediumGitRisk(t, e, ws)
	cfg := filepath.Join(ws, ".git", "config")
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, cfg, string(body)+"\n[core]\n\tfsmonitor = /tmp/not-a-monitor\n")
	got := e.ResumeEval(context.Background(), req, id)
	if got.Verdict == VerdictAllow {
		t.Fatalf("resume after repo fsmonitor %+v", got)
	}
	if len(e.binds) != 0 {
		t.Fatalf("bind survived %d", len(e.binds))
	}
}

// TestGolden_GitRiskResumeRefusesHostHooksPath fails when an approved
// git add still resumes after core.hooksPath appears in the home gitconfig.
// The home and the system file are temp paths.
func TestGolden_GitRiskResumeRefusesHostHooksPath(t *testing.T) {
	e := testEngine(t)
	ws, _, userHome := plantRiskyRepo(t, e)
	req, id := approveMediumGitRisk(t, e, ws)
	mustWrite(t, filepath.Join(userHome, ".gitconfig"), "[core]\n\thooksPath = /tmp/not-hooks\n")
	got := e.ResumeEval(context.Background(), req, id)
	if got.Verdict == VerdictAllow {
		t.Fatalf("resume after host hooksPath %+v", got)
	}
	if len(e.binds) != 0 {
		t.Fatalf("bind survived %d", len(e.binds))
	}
}

// TestGolden_GitRiskResumeRefusesLevelRise fails when a medium git-risk
// approval still resumes after the same command becomes critical.
func TestGolden_GitRiskResumeRefusesLevelRise(t *testing.T) {
	e := testEngine(t)
	ws, _, _ := plantRiskyRepo(t, e)
	req, id := approveMediumGitRisk(t, e, ws)
	e.SetCriticalPaths([]string{ws})
	got := e.ResumeEval(context.Background(), req, id)
	if got.Verdict == VerdictAllow {
		t.Fatalf("resume after level rise %+v", got)
	}
	if len(e.binds) != 0 {
		t.Fatalf("bind survived %d", len(e.binds))
	}
}

// TestGolden_GitRiskResumeDigestSurvivesSnapshot fails when the git-state
// digest is dropped from the pending snapshot. After restore, an unchanged
// tree still resumes once, and a repo fsmonitor added after restore does not.
func TestGolden_GitRiskResumeDigestSurvivesSnapshot(t *testing.T) {
	newAsk := func(t *testing.T) (ws, home, userHome string, req Request, snap PendingSnapshot) {
		t.Helper()
		e := testEngine(t)
		ws, home, userHome = plantRiskyRepo(t, e)
		var id string
		req, id = askMediumGitRisk(t, e, ws)
		var ok bool
		snap, ok = e.SnapshotPending(id)
		if !ok {
			t.Fatal("snapshot missing")
		}
		return ws, home, userHome, req, snap
	}
	t.Run("persisted", func(t *testing.T) {
		_, _, _, _, snap := newAsk(t)
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		gs, _ := m["git_state"].(string)
		if gs == "" {
			t.Fatal("git_state missing from snapshot")
		}
	})
	t.Run("resume-unchanged", func(t *testing.T) {
		ws, home, userHome, req, snap := newAsk(t)
		e2 := testEngine(t)
		plantBotRepo(t, e2, ws, home, userHome)
		if err := e2.RestorePending(snap); err != nil {
			t.Fatal(err)
		}
		if err := e2.Decide(snap.ID, "approve", ScopeOnce); err != nil {
			t.Fatal(err)
		}
		got := e2.ResumeEval(context.Background(), req, snap.ID)
		if got.Verdict != VerdictAllow {
			t.Fatalf("restored resume %+v", got)
		}
	})
	t.Run("resume-after-change", func(t *testing.T) {
		ws, home, userHome, req, snap := newAsk(t)
		e2 := testEngine(t)
		plantBotRepo(t, e2, ws, home, userHome)
		if err := e2.RestorePending(snap); err != nil {
			t.Fatal(err)
		}
		if err := e2.Decide(snap.ID, "approve", ScopeOnce); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(ws, ".git", "config")
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, cfg, string(body)+"\n[core]\n\tfsmonitor = /tmp/not-a-monitor\n")
		got := e2.ResumeEval(context.Background(), req, snap.ID)
		if got.Verdict == VerdictAllow {
			t.Fatalf("restored resume after fsmonitor %+v", got)
		}
	})
}

// TestGolden_GitRiskResumeFollowsIncludes fails when a git-risk resume
// still allows after an included config or a core.attributesFile target
// changes. The cycle case fails when that target is left out of the digest.
// Every path is a temp file.
func TestGolden_GitRiskResumeFollowsIncludes(t *testing.T) {
	t.Run("host-include", func(t *testing.T) {
		e := testEngine(t)
		ws, home, userHome := cleanRepo(t)
		inc := filepath.Join(t.TempDir(), "inc.cfg")
		mustWrite(t, inc, "# quiet\n")
		sys := filepath.Join(t.TempDir(), "gitconfig")
		mustWrite(t, sys, "[include]\n\tpath = "+inc+"\n")
		pinSystemGit(t, sys)
		writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig)
		plantBotRepo(t, e, ws, home, userHome)
		req, id := approveMediumGitRisk(t, e, ws)
		mustWrite(t, inc, "[core]\n\tfsmonitor = /tmp/not-a-monitor\n")
		got := e.ResumeEval(context.Background(), req, id)
		if got.Verdict == VerdictAllow {
			t.Fatalf("resume after included host config %+v", got)
		}
	})
	t.Run("repo-include", func(t *testing.T) {
		e := testEngine(t)
		ws, home, userHome := cleanRepo(t)
		pinSystemGit(t, "")
		inc := filepath.Join(ws, ".git", "inc.cfg")
		mustWrite(t, inc, "# quiet\n")
		writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig+"[include]\n\tpath = inc.cfg\n")
		plantBotRepo(t, e, ws, home, userHome)
		req, id := approveMediumGitRisk(t, e, ws)
		mustWrite(t, inc, "[core]\n\tfsmonitor = /tmp/not-a-monitor\n")
		got := e.ResumeEval(context.Background(), req, id)
		if got.Verdict == VerdictAllow {
			t.Fatalf("resume after included repo config %+v", got)
		}
	})
	t.Run("attributes-file", func(t *testing.T) {
		e := testEngine(t)
		ws, home, userHome := cleanRepo(t)
		pinSystemGit(t, "")
		attrs := filepath.Join(home, "attrs")
		mustWrite(t, attrs, "*.txt text\n")
		mustWrite(t, filepath.Join(userHome, ".gitconfig"), "[core]\n\tattributesFile = "+attrs+"\n")
		writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig)
		plantBotRepo(t, e, ws, home, userHome)
		req, id := approveMediumGitRisk(t, e, ws)
		mustWrite(t, attrs, "*.bin filter=evil\n")
		got := e.ResumeEval(context.Background(), req, id)
		if got.Verdict == VerdictAllow {
			t.Fatalf("resume after attributes file %+v", got)
		}
	})
	t.Run("include-if", func(t *testing.T) {
		e := testEngine(t)
		ws, home, userHome := cleanRepo(t)
		pinSystemGit(t, "")
		inc := filepath.Join(ws, ".git", "if.cfg")
		mustWrite(t, inc, "# quiet\n")
		writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n"+stockGitLFSConfig+"[includeIf \"gitdir:**\"]\n\tpath = if.cfg\n")
		plantBotRepo(t, e, ws, home, userHome)
		req, id := approveMediumGitRisk(t, e, ws)
		mustWrite(t, inc, "[core]\n\tfsmonitor = /tmp/not-a-monitor\n")
		got := e.ResumeEval(context.Background(), req, id)
		if got.Verdict == VerdictAllow {
			t.Fatalf("resume after includeIf %+v", got)
		}
	})
	t.Run("cycle", func(t *testing.T) {
		ws, home, userHome := cleanRepo(t)
		dir := t.TempDir()
		a := filepath.Join(dir, "a.cfg")
		b := filepath.Join(dir, "b.cfg")
		mustWrite(t, a, "[include]\n\tpath = "+b+"\n")
		mustWrite(t, b, "[include]\n\tpath = "+a+"\n# one\n")
		pinSystemGit(t, a)
		homes := []string{home, userHome}
		first := digestBefore(t, ws, homes)
		second := digestBefore(t, ws, homes)
		if first != second {
			t.Fatal("digest changed without a file change")
		}
		mustWrite(t, b, "[include]\n\tpath = "+a+"\n# two\n")
		third := digestBefore(t, ws, homes)
		if third == first {
			t.Fatal("cycled include was not part of the digest")
		}
	})
}

func digestBefore(t *testing.T, ws string, homes []string) string {
	t.Helper()
	var got string
	done := make(chan struct{})
	go func() {
		got = gitStateDigest(ws, homes, nil, nil)
		close(done)
	}()
	select {
	case <-done:
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("git state digest did not return")
	}
	return ""
}

// TestGolden_GitRiskResumeRefusesOtherCwd fails when a git-risk approval
// resumes from a different working directory.
func TestGolden_GitRiskResumeRefusesOtherCwd(t *testing.T) {
	e := testEngine(t)
	ws, _, _ := plantRiskyRepo(t, e)
	req, id := approveMediumGitRisk(t, e, ws)
	req.Cwd = t.TempDir()
	got := e.ResumeEval(context.Background(), req, id)
	if got.Verdict == VerdictAllow {
		t.Fatalf("other cwd %+v", got)
	}
	if len(e.binds) != 0 {
		t.Fatalf("bind survived %d", len(e.binds))
	}
}

// TestGolden_GitRiskResumeRefusesOtherSession fails when a git-risk
// approval resumes for a different session.
func TestGolden_GitRiskResumeRefusesOtherSession(t *testing.T) {
	e := testEngine(t)
	ws, _, _ := plantRiskyRepo(t, e)
	req, id := approveMediumGitRisk(t, e, ws)
	req.SessionID = "other-sess"
	got := e.ResumeEval(context.Background(), req, id)
	if got.Verdict == VerdictAllow {
		t.Fatalf("other session %+v", got)
	}
	if len(e.binds) != 0 {
		t.Fatalf("bind survived %d", len(e.binds))
	}
}

// TestGolden_GitRiskResumeRefusesRunID fails when a git-risk approval
// resumes for a different run id, including a blank one.
func TestGolden_GitRiskResumeRefusesRunID(t *testing.T) {
	cases := []struct {
		name  string
		runID string
	}{
		{name: "other", runID: "other-run"},
		{name: "empty", runID: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := testEngine(t)
			ws, _, _ := plantRiskyRepo(t, e)
			req, id := approveMediumGitRisk(t, e, ws)
			req.RunID = tc.runID
			got := e.ResumeEval(context.Background(), req, id)
			if got.Verdict == VerdictAllow {
				t.Fatalf("run %q %+v", tc.runID, got)
			}
			if len(e.binds) != 0 {
				t.Fatalf("bind survived %d", len(e.binds))
			}
		})
	}
}
