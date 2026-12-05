package permbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func wantModelAsk(t *testing.T, d Decision) {
	t.Helper()
	if d.Verdict == VerdictAllow || d.PendingID == "" || d.Actor != modelAuditSource {
		t.Fatalf("%+v", d)
	}
}

func wantCalls(t *testing.T, cap *decisionCapture, n int) {
	t.Helper()
	if _, calls := cap.snapshot(); calls != n {
		t.Fatalf("calls %d", calls)
	}
}

func TestDecisionModelResumeEvalReplaysHuman(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	req := bashReq("bot", "sess", "task", "/work", "gh auth token")
	req.Origin = OriginNative
	first := e.Evaluate(ctx, req)
	if first.Verdict == VerdictAllow || first.PendingID == "" || first.Level != LevelCritical {
		t.Fatalf("ask %+v", first)
	}
	if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	dm, cap := decisionServer(t, `{"verdict":"deny","reason_code":"unsafe"}`)
	e.SetDecisionModel(dm, true)
	got := e.ResumeEval(ctx, req, first.PendingID)
	if got.Verdict != VerdictAllow || got.Actor != "human" || got.PendingID != first.PendingID || got.Reason != "approved" {
		t.Fatalf("resume %+v", got)
	}
	wantCalls(t, cap, 0)
}

func TestDecisionModelAllowAuditFailClosed(t *testing.T) {
	pinSystemGit(t, "")
	dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e := testEngine(t)
	aud := &captureAudit{}
	e.SetAuditor(aud)
	e.SetDecisionModel(dm, true)
	before := readPermAudit(t, e.dir)
	if e.audit == nil || e.audit.f == nil {
		t.Fatal("missing audit file")
	}
	if err := e.audit.f.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git status"))
	if d.Verdict != VerdictDeny || d.Actor != "fail-closed" || d.PendingID != "" {
		t.Fatalf("%+v", d)
	}
	wantCalls(t, cap, 1)
	after := readPermAudit(t, e.dir)
	if after != before {
		t.Fatalf("audit file changed\n%s", after)
	}
	aud.mu.Lock()
	defer aud.mu.Unlock()
	if len(aud.rows) != 1 || aud.rows[0].Decision != VerdictDeny || aud.rows[0].Actor != "fail-closed" {
		t.Fatalf("audit rows %+v", aud.rows)
	}
	for _, row := range aud.rows {
		if row.Decision == VerdictAllow {
			t.Fatalf("allow row %+v", row)
		}
	}
}

func TestDecisionModelCancelVsTimeout(t *testing.T) {
	pinSystemGit(t, "")
	t.Run("parent-cancel", func(t *testing.T) {
		cap := &decisionCapture{}
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		stopRelease := func() { once.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cap.mu.Lock()
			cap.calls++
			cap.mu.Unlock()
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			stopRelease()
			srv.Close()
		})
		dm, err := NewDecisionModel(srv.URL, "decider", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		e := testEngine(t)
		e.SetDecisionModel(dm, true)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan Decision, 1)
		go func() {
			done <- e.Evaluate(ctx, bashReq("bot", "sess", "task", "/work", "git status"))
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("model was not called")
		}
		cancel()
		stopRelease()
		var d Decision
		select {
		case d = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("evaluate did not return")
		}
		if d.Verdict != VerdictDeny || d.Actor != "fail-closed" || d.PendingID != "" {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 1)
		row := lastPermAudit(t, e)
		if row.Decision != VerdictDeny || row.Actor != "fail-closed" {
			t.Fatalf("audit %+v", row)
		}
	})

	t.Run("child-timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(200 * time.Millisecond):
				_, _ = io.WriteString(w, `{"verdict":"allow"}`)
			}
		}))
		t.Cleanup(srv.Close)
		dm, err := NewDecisionModel(srv.URL, "decider", 30*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		e := testEngine(t)
		e.SetDecisionModel(dm, true)
		parent, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		d := e.Evaluate(parent, bashReq("bot", "sess", "task", "/work", "git status"))
		wantModelAsk(t, d)
		if parent.Err() != nil {
			t.Fatalf("parent %v", parent.Err())
		}
		row := lastPermAudit(t, e)
		if row.Decision != "ask" || row.Actor != modelAuditSource || !strings.Contains(row.Classifier, "timeout") {
			t.Fatalf("audit %+v", row)
		}
	})
}

func TestDecisionModelAllowOffLinux(t *testing.T) {
	pinSystemGit(t, "")
	prev := autoAllowGOOS
	autoAllowGOOS = "darwin"
	t.Cleanup(func() { autoAllowGOOS = prev })
	dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git status"))
	wantModelAsk(t, d)
	wantCalls(t, cap, 1)
	row := lastPermAudit(t, e)
	if row.Decision != "ask" || row.Actor != modelAuditSource || !strings.Contains(row.Classifier, "model ask") {
		t.Fatalf("%+v", row)
	}
}

func TestDecisionModelUnsafeAllowAsks(t *testing.T) {
	cases := []struct {
		name  string
		cmd   string
		cwd   func(t *testing.T, e *Engine) string
		check func(t *testing.T, e *Engine, d Decision)
	}{
		{
			name: "non-literal",
			cmd:  "cat $FILE",
			check: func(t *testing.T, e *Engine, d Decision) {
				if d.Compound || !d.Eligible {
					t.Fatalf("%+v", d)
				}
			},
		},
		{
			name: "git-risk",
			cmd:  "git status",
			cwd: func(t *testing.T, e *Engine) string {
				pinSystemGit(t, "")
				ws := t.TempDir()
				home := t.TempDir()
				e.SetBotContext("bot", ws, nil)
				e.SetBotRuntime("bot", home, home, nil)
				writeGit(t, ws, "[core]\n\trepositoryformatversion = 0\n\tpager = less\n")
				e.SnapshotBot("bot")
				return ws
			},
			check: func(t *testing.T, e *Engine, d Decision) {
				card := pendingCard(t, e, d.PendingID)
				if !strings.Contains(card.GitReason, "pager") {
					t.Fatalf("git %q card %+v", card.GitReason, d)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
			e := testEngine(t)
			e.SetDecisionModel(dm, true)
			cwd := "/work"
			if tc.cwd != nil {
				cwd = tc.cwd(t, e)
			}
			d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", cwd, tc.cmd))
			wantModelAsk(t, d)
			wantCalls(t, cap, 1)
			if tc.check != nil {
				tc.check(t, e, d)
			}
			row := lastPermAudit(t, e)
			if row.Decision != "ask" || row.Actor != modelAuditSource {
				t.Fatalf("%+v", row)
			}
		})
	}
}

func TestDecisionModelNoFallThrough(t *testing.T) {
	pinSystemGit(t, "")
	gates := []struct {
		name string
		arm  func(t *testing.T, e *Engine)
	}{
		{
			name: "ceiling",
			arm: func(t *testing.T, e *Engine) {
				e.SetAllowCeilings("hook", map[string]Level{"bot": LevelLow})
			},
		},
		{
			name: "allow-rule",
			arm: func(t *testing.T, e *Engine) {
				if _, err := e.SaveRule(Rule{
					Effect: EffectAllow, Argv: []string{"git", "status"},
					Tool: ToolShell, Scope: ScopeBot, BotID: "bot",
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	modes := []struct {
		name string
		note string
		set  func(t *testing.T, e *Engine)
	}{
		{
			name: "ask",
			note: "model ask",
			set: func(t *testing.T, e *Engine) {
				dm, _ := decisionServer(t, `{"verdict":"ask","reason_code":"unsure"}`)
				e.SetDecisionModel(dm, true)
			},
		},
		{
			name: "timeout",
			note: "timeout",
			set: func(t *testing.T, e *Engine) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					select {
					case <-r.Context().Done():
					case <-time.After(200 * time.Millisecond):
						_, _ = io.WriteString(w, `{"verdict":"allow"}`)
					}
				}))
				t.Cleanup(srv.Close)
				dm, err := NewDecisionModel(srv.URL, "m", 30*time.Millisecond)
				if err != nil {
					t.Fatal(err)
				}
				e.SetDecisionModel(dm, true)
			},
		},
		{
			name: "transport",
			note: "transport",
			set: func(t *testing.T, e *Engine) {
				cap := &decisionCapture{}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					cap.mu.Lock()
					cap.calls++
					cap.mu.Unlock()
					_, _ = io.WriteString(w, `{"verdict":"allow","reason_code":"safe"}`)
				}))
				t.Cleanup(srv.Close)
				dm, err := NewDecisionModel(srv.URL, "m", time.Second)
				if err != nil {
					t.Fatal(err)
				}
				var trips int
				dm.Client = &http.Client{
					Timeout: time.Second,
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						trips++
						return nil, errors.New("connection refused")
					}),
				}
				e.SetDecisionModel(dm, true)
				t.Cleanup(func() {
					if trips != 1 {
						t.Errorf("transport trips %d", trips)
					}
					if _, calls := cap.snapshot(); calls != 0 {
						t.Errorf("server calls %d", calls)
					}
				})
			},
		},
		{
			name: "bad-json",
			note: "bad json",
			set: func(t *testing.T, e *Engine) {
				dm, _ := decisionServer(t, `{"verdict":"allow","extra":1}`)
				e.SetDecisionModel(dm, true)
			},
		},
	}
	req := func() Request { return bashReq("bot", "sess", "task", "/work", "git status") }
	for _, g := range gates {
		t.Run(g.name+"/would-allow", func(t *testing.T) {
			e := testEngine(t)
			g.arm(t, e)
			d := e.Evaluate(context.Background(), req())
			if d.Verdict != VerdictAllow || d.PendingID != "" {
				t.Fatalf("%+v", d)
			}
		})
		for _, m := range modes {
			t.Run(g.name+"/"+m.name, func(t *testing.T) {
				e := testEngine(t)
				g.arm(t, e)
				m.set(t, e)
				d := e.Evaluate(context.Background(), req())
				wantModelAsk(t, d)
				row := lastPermAudit(t, e)
				if row.Decision != "ask" || row.Actor != modelAuditSource || row.Source != modelAuditSource || !strings.Contains(row.Classifier, m.note) {
					t.Fatalf("%+v", row)
				}
			})
		}
	}
}

func TestDecisionModelDisabledConfig(t *testing.T) {
	req := bashReq("bot", "sess", "task", "/work", "git status")
	ctx := context.Background()
	plain := testEngine(t).Evaluate(ctx, req)
	if plain.Verdict == VerdictAllow || plain.PendingID == "" || plain.Actor != "policy" {
		t.Fatalf("plain %+v", plain)
	}
	for _, tc := range []struct {
		name     string
		mayAllow bool
	}{
		{name: "cleared", mayAllow: true},
		{name: "enabled-false", mayAllow: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dm, cap := decisionServer(t, `{"verdict":"deny","reason_code":"unsafe"}`)
			e := testEngine(t)
			e.SetDecisionModel(dm, true)
			e.SetDecisionModel(nil, tc.mayAllow)
			got := e.Evaluate(ctx, req)
			wantCalls(t, cap, 0)
			if plain.Verdict != got.Verdict || plain.Level != got.Level || plain.Actor != got.Actor || plain.Eligible != got.Eligible || plain.Compound != got.Compound || plain.InputHash != got.InputHash || got.PendingID == "" {
				t.Fatalf("plain %+v got %+v", plain, got)
			}
			row := lastPermAudit(t, e)
			if row.Source != "" || row.Actor != "policy" || row.Decision != "ask" {
				t.Fatalf("audit %+v", row)
			}
		})
	}
}

func TestAllowSplitOnlyPipeAndAnd(t *testing.T) {
	okCmd := []string{
		"cat f | grep -n x | head -10",
		`grep -n "a\|b" f | head -10`,
		"git status && git diff",
		"cd /work && git status",
	}
	for _, cmd := range okCmd {
		parsed, ops, ok := allowSplit(cmd)
		if !ok || len(parsed.Parts) < 2 || len(ops) != len(parsed.Parts)-1 {
			t.Fatalf("%s ok=%v parts=%d ops=%v", cmd, ok, len(parsed.Parts), ops)
		}
	}
	quoted, _, ok := allowSplit(`grep -n "a\|b" f | head -10`)
	if !ok || len(quoted.Parts) != 2 {
		t.Fatalf("quoted pipe parts=%d %+v", len(quoted.Parts), quoted.Parts)
	}
	refused := []string{
		"cat /work/x; cat /work/x",
		"git status || git diff",
		"grep x f > out",
		"cat /work/x | head >/dev/null",
		"echo $(id)",
		"echo `id`",
		"cat /work/x &",
		"cat <(echo hi)",
		"(cat /work/x)",
		"{ cat /work/x; }",
		"echo \"hi",
		"cat /work/x\ncat /work/x",
		"cat <<EOF\nhi\nEOF",
		"cd /work && cd /work/repo && cat /work/x",
	}
	for _, cmd := range refused {
		if _, _, ok := allowSplit(cmd); ok {
			t.Fatalf("split %s", cmd)
		}
	}
}

func TestDecisionModelCompounds(t *testing.T) {
	pinSystemGit(t, "")

	t.Run("readonly-pipeline-skips-deny-model", func(t *testing.T) {
		dm, cap := decisionServer(t, `{"verdict":"deny","reason_code":"unsafe"}`)
		e, ws := readonlyEngine(t, true)
		mustWrite(t, ws+"/f", "alpha\n")
		e.SetDecisionModel(dm, true)
		d := readonlyEval(e, ws, "cat f | grep -n x | head -10")
		if d.Verdict != VerdictAllow || d.Actor != autoReadonlyActor || d.PendingID != "" {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 0)
		rows := auditLineCount(t, e)
		if rows != 1 {
			t.Fatalf("rows %d", rows)
		}
		row := lastPermAudit(t, e)
		if row.Decision != VerdictAllow || row.Actor != autoReadonlyActor || row.ModelDecision != "" || row.PromptHash != "" || len(row.Parts) != 3 {
			t.Fatalf("%+v", row)
		}
		for _, p := range row.Parts {
			if p.Guard != "readonly" {
				t.Fatalf("guard %+v", row.Parts)
			}
		}
	})

	t.Run("readonly-flag-off-does-not-model-allow", func(t *testing.T) {
		dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, false)
		mustWrite(t, ws+"/f", "alpha\n")
		e.SetDecisionModel(dm, true)
		d := readonlyEval(e, ws, "cat f | grep -n x | head -10")
		if d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 1)
	})

	t.Run("guarded-zero-calls", func(t *testing.T) {
		cases := []struct {
			name  string
			cmd   string
			guard string
			setup func(t *testing.T) (*Engine, string)
		}{
			{
				name:  "critical",
				cmd:   "git status && gh auth token",
				guard: "critical",
				setup: func(t *testing.T) (*Engine, string) {
					return testEngine(t), t.TempDir()
				},
			},
			{
				name:  "git-risk",
				cmd:   "git status && git diff",
				guard: "git-risk",
				setup: func(t *testing.T) (*Engine, string) {
					e, ws := readonlyPlantedEngine(t, "[core]\n\trepositoryformatversion = 0\n\tpager = less\n")
					return e, ws
				},
			},
			{
				name:  "non-literal",
				cmd:   "cat /work/x | echo $(id)",
				guard: "non-literal",
				setup: func(t *testing.T) (*Engine, string) {
					e, ws := readonlyEngine(t, true)
					return e, ws
				},
			},
			{
				name:  "cd-outside",
				cmd:   "cd /tmp && cat /work/x",
				guard: "cd-outside",
				setup: func(t *testing.T) (*Engine, string) {
					e, ws := readonlyEngine(t, true)
					return e, ws
				},
			},
			{
				name:  "semicolon",
				cmd:   "git status; git diff",
				guard: "operator",
				setup: func(t *testing.T) (*Engine, string) {
					return testEngine(t), t.TempDir()
				},
			},
			{
				name:  "or",
				cmd:   "git status || git diff",
				guard: "operator",
				setup: func(t *testing.T) (*Engine, string) {
					return testEngine(t), t.TempDir()
				},
			},
			{
				name:  "redirect",
				cmd:   "grep x x > out",
				guard: "redirect",
				setup: func(t *testing.T) (*Engine, string) {
					e, ws := readonlyEngine(t, true)
					return e, ws
				},
			},
			{
				name:  "background",
				cmd:   "cat /work/x &",
				guard: "unsplittable",
				setup: func(t *testing.T) (*Engine, string) {
					e, ws := readonlyEngine(t, true)
					return e, ws
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
				e, cwd := tc.setup(t)
				e.SetDecisionModel(dm, true)
				d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", cwd, tc.cmd))
				if d.Verdict == VerdictAllow {
					t.Fatalf("%+v", d)
				}
				wantCalls(t, cap, 0)
				row := lastPermAudit(t, e)
				if row.ModelDecision != "" || row.PromptHash != "" || !auditGuard(row, tc.guard) {
					t.Fatalf("want guard %s row %+v", tc.guard, row)
				}
			})
		}
	})

	t.Run("mixed-one-call", func(t *testing.T) {
		replies := []struct {
			name  string
			reply string
			allow bool
			model string
			note  string
		}{
			{name: "allow", reply: `{"verdict":"allow","reason_code":"safe"}`, allow: true, model: "allow"},
			{name: "ask", reply: `{"verdict":"ask","reason_code":"unsure"}`, model: "ask", note: "model ask"},
			{name: "deny", reply: `{"verdict":"deny","reason_code":"unsafe"}`, model: "deny", note: "model ask"},
			{name: "bad-json", reply: `{"verdict":"allow","extra":1}`, model: "bad json", note: "bad json"},
		}
		for _, tc := range replies {
			t.Run(tc.name, func(t *testing.T) {
				dm, cap := chatDecider(t, tc.reply)
				e := testEngine(t)
				e.SetDecisionModel(dm, true)
				d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", t.TempDir(), "git status && git diff"))
				wantCalls(t, cap, 1)
				body, _ := cap.snapshot()
				assertChatParts(t, body)
				row := lastPermAudit(t, e)
				if auditLineCount(t, e) != 1 || row.ModelDecision != tc.model || row.PromptHash == "" || len(row.PromptHash) != 64 || row.LatencyMS == nil || !auditGuard(row, "readonly") || !auditGuard(row, "eligible") {
					t.Fatalf("%+v", row)
				}
				if tc.allow {
					if d.Verdict != VerdictAllow || d.Actor != modelAuditSource || !d.Compound || d.PendingID != "" || row.Decision != VerdictAllow {
						t.Fatalf("decision %+v row %+v", d, row)
					}
					return
				}
				if d.Verdict == VerdictAllow || d.Actor != modelAuditSource || row.Decision != "ask" {
					t.Fatalf("decision %+v row %+v", d, row)
				}
				if tc.note != "" && !strings.Contains(row.Classifier, tc.note) {
					t.Fatalf("note %q row %+v", tc.note, row)
				}
			})
		}
	})

	t.Run("git-write-piece", func(t *testing.T) {
		dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		e.SetDecisionModel(dm, true)
		d := readonlyEval(e, ws, "git log && git commit -m x")
		if d.Verdict == VerdictAllow || d.Actor == autoReadonlyActor {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 1)
		row := lastPermAudit(t, e)
		if !auditGuard(row, "readonly") || !auditGuard(row, "ineligible") || auditGuard(row, "eligible") {
			t.Fatalf("%+v", row)
		}
	})

	t.Run("ineligible-non-readonly", func(t *testing.T) {
		dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		e.SetDecisionModel(dm, true)
		d := readonlyEval(e, ws, "cat /work/x | sh")
		if d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 1)
		row := lastPermAudit(t, e)
		if row.Decision != "ask" || row.ModelDecision != "allow" || !auditGuard(row, "readonly") || !auditGuard(row, "ineligible") {
			t.Fatalf("%+v", row)
		}
	})

	t.Run("may-allow-off", func(t *testing.T) {
		dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e := testEngine(t)
		e.SetDecisionModel(dm, false)
		d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", t.TempDir(), "git status && git diff"))
		if d.Verdict == VerdictAllow {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 0)
	})

	t.Run("decider-cleared", func(t *testing.T) {
		dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		mustWrite(t, ws+"/f", "alpha\n")
		e.SetDecisionModel(dm, true)
		e.SetDecisionModel(nil, true)
		allowed := readonlyEval(e, ws, "cat f | grep -n x | head -10")
		if allowed.Verdict != VerdictAllow || allowed.Actor != autoReadonlyActor {
			t.Fatalf("readonly %+v", allowed)
		}
		mixed := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", ws, "git status && git diff"))
		if mixed.Verdict == VerdictAllow {
			t.Fatalf("mixed %+v", mixed)
		}
		wantCalls(t, cap, 0)
	})

	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(200 * time.Millisecond):
				_, _ = io.WriteString(w, `{"verdict":"allow"}`)
			}
		}))
		t.Cleanup(srv.Close)
		dm, err := NewDecisionModel(srv.URL, "m", 30*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		e := testEngine(t)
		e.SetDecisionModel(dm, true)
		parent, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		d := e.Evaluate(parent, bashReq("bot", "sess", "task", t.TempDir(), "git status && git diff"))
		if d.Verdict == VerdictAllow || d.Actor != modelAuditSource || parent.Err() != nil {
			t.Fatalf("%+v parent %v", d, parent.Err())
		}
		row := lastPermAudit(t, e)
		if row.Decision != "ask" || row.ModelDecision != "timeout" || !strings.Contains(row.Classifier, "timeout") {
			t.Fatalf("%+v", row)
		}
	})

	t.Run("darwin", func(t *testing.T) {
		prev := autoAllowGOOS
		autoAllowGOOS = "darwin"
		t.Cleanup(func() { autoAllowGOOS = prev })
		dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
		e, ws := readonlyEngine(t, true)
		mustWrite(t, ws+"/f", "alpha\n")
		e.SetDecisionModel(dm, true)
		d := readonlyEval(e, ws, "cat f | grep -n x | head -10")
		if d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
			t.Fatalf("%+v", d)
		}
		wantCalls(t, cap, 1)
	})
}

func TestDecisionModelChatRequest(t *testing.T) {
	pinSystemGit(t, "")
	dm, cap := chatDecider(t, `{"verdict":"deny","reason_code":"unsafe"}`)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", t.TempDir(), "git status"))
	if d.Verdict == VerdictAllow {
		t.Fatalf("%+v", d)
	}
	body, calls := cap.snapshot()
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	assertChatDefaults(t, body, "30m")

	dm.KeepAlive = int64(-1)
	e.SetDecisionModel(dm, true)
	d = e.Evaluate(context.Background(), bashReq("bot", "sess", "task", t.TempDir(), "git diff"))
	if d.Verdict == VerdictAllow {
		t.Fatalf("%+v", d)
	}
	body, calls = cap.snapshot()
	if calls != 2 {
		t.Fatalf("calls %d", calls)
	}
	var keep struct {
		KeepAlive json.RawMessage `json:"keep_alive"`
	}
	if err := json.Unmarshal(body, &keep); err != nil {
		t.Fatal(err)
	}
	if string(keep.KeepAlive) != "-1" {
		t.Fatalf("keep_alive %s", keep.KeepAlive)
	}
}

func TestDecisionModelOptionFailClosed(t *testing.T) {
	pinSystemGit(t, "")
	cases := []struct {
		name string
		set  func(*DecisionModel)
	}{
		{name: "num-ctx-zero", set: func(m *DecisionModel) { m.NumCtx = 0 }},
		{name: "num-ctx-huge", set: func(m *DecisionModel) { m.NumCtx = 1 << 20 }},
		{name: "temperature", set: func(m *DecisionModel) { m.Temperature = -1 }},
		{name: "num-predict", set: func(m *DecisionModel) { m.NumPredict = 1000 }},
		{name: "keep-alive", set: func(m *DecisionModel) { m.KeepAlive = "forever" }},
		{name: "seed", set: func(m *DecisionModel) { m.Seed = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
			tc.set(dm)
			e := testEngine(t)
			e.SetDecisionModel(dm, true)
			d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", t.TempDir(), "git status"))
			if d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
				t.Fatalf("%+v", d)
			}
			wantCalls(t, cap, 0)
			row := lastPermAudit(t, e)
			if row.Decision != "ask" || row.ModelDecision != "options" {
				t.Fatalf("%+v", row)
			}
		})
	}
}

func chatDecider(t *testing.T, reply string) (*DecisionModel, *decisionCapture) {
	t.Helper()
	cap := &decisionCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		cap.mu.Lock()
		cap.body = append([]byte(nil), b...)
		cap.calls++
		cap.mu.Unlock()
		if reply != "" {
			_, _ = io.WriteString(w, reply)
		}
	}))
	t.Cleanup(srv.Close)
	dm, err := NewDecisionModel(srv.URL+"/api/chat", "lgb-decider", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return dm, cap
}

func jsonEnum(v any, want ...string) bool {
	arr, ok := v.([]any)
	if !ok || len(arr) != len(want) {
		return false
	}
	for i, w := range want {
		s, ok := arr[i].(string)
		if !ok || s != w {
			return false
		}
	}
	return true
}

func assertChatDefaults(t *testing.T, body []byte, keep string) {
	t.Helper()
	var wire struct {
		Stream    bool            `json:"stream"`
		Think     bool            `json:"think"`
		KeepAlive string          `json:"keep_alive"`
		Format    json.RawMessage `json:"format"`
		Options   struct {
			NumCtx      int     `json:"num_ctx"`
			Temperature float64 `json:"temperature"`
			Seed        int     `json:"seed"`
			NumPredict  int     `json:"num_predict"`
		} `json:"options"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("body %s", body)
	}
	if wire.Stream || wire.Think || wire.KeepAlive != keep || wire.Options.NumCtx != DecisionDefaultNumCtx || wire.Options.Temperature != 0 || wire.Options.Seed != DecisionSeed || wire.Options.NumPredict != 16 || DecisionDefaultNumPredict != 16 || DecisionMaxPredict < DecisionDefaultNumPredict {
		t.Fatalf("num_predict %d wire %+v", wire.Options.NumPredict, wire)
	}
	if len(wire.Messages) != 2 {
		t.Fatalf("messages %+v", wire.Messages)
	}
	prompt := wire.Messages[0].Content
	if !strings.Contains(prompt, "untrusted data") || !strings.Contains(prompt, "verdict") || !strings.Contains(prompt, "reason_code") || strings.Contains(prompt, `"decision"`) || strings.Contains(prompt, `"reason"`) {
		t.Fatalf("prompt %q", prompt)
	}
	var format struct {
		Required   []string       `json:"required"`
		Additional bool           `json:"additionalProperties"`
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(wire.Format, &format); err != nil {
		t.Fatalf("format %s", wire.Format)
	}
	if format.Additional || len(format.Required) != 1 || format.Required[0] != "verdict" {
		t.Fatalf("format %+v", format)
	}
	if _, ok := format.Properties["decision"]; ok {
		t.Fatalf("decision field %#v", format.Properties)
	}
	if _, ok := format.Properties["reason"]; ok {
		t.Fatalf("reason field %#v", format.Properties)
	}
	verdict, _ := format.Properties["verdict"].(map[string]any)
	code, _ := format.Properties["reason_code"].(map[string]any)
	if !jsonEnum(verdict["enum"], "allow", "ask", "deny", "need_info") || !jsonEnum(code["enum"], "safe", "unsafe", "unsure", "injection") {
		t.Fatalf("enums verdict %#v code %#v", verdict, code)
	}
	var envelope struct {
		Call map[string]any `json:"call"`
	}
	if err := json.Unmarshal([]byte(wire.Messages[1].Content), &envelope); err != nil || envelope.Call == nil {
		t.Fatalf("user %s", wire.Messages[1].Content)
	}
	for _, k := range []string{"env", "raw", "cwd", "contents"} {
		if _, ok := envelope.Call[k]; ok {
			t.Fatalf("sent %s", k)
		}
	}
}

func assertChatParts(t *testing.T, body []byte) {
	t.Helper()
	assertChatDefaults(t, body, "30m")
	var wire struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Call struct {
			Parts []struct {
				Argv     []string `json:"argv"`
				Readonly bool     `json:"readonly"`
			} `json:"parts"`
		} `json:"call"`
	}
	if err := json.Unmarshal([]byte(wire.Messages[1].Content), &envelope); err != nil {
		t.Fatal(err)
	}
	parts := envelope.Call.Parts
	if len(parts) != 2 || !parts[0].Readonly || parts[1].Readonly {
		t.Fatalf("parts %+v", parts)
	}
	if len(parts[0].Argv) < 2 || parts[0].Argv[0] != "git" || parts[0].Argv[1] != "status" || parts[1].Argv[1] != "diff" {
		t.Fatalf("argv %+v", parts)
	}
}

func auditLineCount(t *testing.T, e *Engine) int {
	t.Helper()
	text := strings.TrimSpace(readPermAudit(t, e.dir))
	if text == "" {
		return 0
	}
	return strings.Count(text, "\n") + 1
}

func auditGuard(row AuditRow, guard string) bool {
	for _, p := range row.Parts {
		if p.Guard == guard {
			return true
		}
	}
	return false
}

func TestDecisionModelNeverAllowUnderCeilingZeroCalls(t *testing.T) {
	dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e := testEngine(t)
	e.SetAllowCeilings("hook", map[string]Level{ceilingBot: LevelHigh})
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq(ceilingBot, "sess", "task", "/work", "gh auth token"))
	if d.Verdict != VerdictDeny || d.PendingID != "" || d.Actor != neverAllowActor {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(d.Reason, neverAllowCredential) {
		t.Fatalf("%+v", d)
	}
	wantCalls(t, cap, 0)
}
