package permbroker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const r1Allow = `{"verdict":"allow","reason_code":"safe"}`

func r1MarkerReached(s *scriptServer, marker string) bool {
	for i := 0; i < s.chatCalls(); i++ {
		if strings.Contains(string(s.body(i)), marker) {
			return true
		}
	}
	return false
}

// SHOULD-1: the deny list runs on the cleaned workspace path, and any
// .git component is refused.
func TestNeedInfoGitSpellingsRefused(t *testing.T) {
	cases := []struct{ asked, onDisk string }{
		{".git/config", ".git/config"},
		{".git/./config", ".git/config"},
		{".git//config", ".git/config"},
		{".git/x/../config", ".git/config"},
		{"./.git/config", ".git/config"},
		{".git/config.worktree", ".git/config.worktree"},
		{".git/modules/sub/config", ".git/modules/sub/config"},
		{".git/HEAD", ".git/HEAD"},
		{"sub/.git/config", "sub/.git/config"},
		{"bare.git/config", "bare.git/config"},
		{".GIT/config", ".GIT/config"},
	}
	for _, c := range cases {
		c := c
		t.Run(strings.NewReplacer("/", "_", ".", "_").Replace(c.asked), func(t *testing.T) {
			ws := t.TempDir()
			mustWrite(t, filepath.Join(ws, c.onDisk), "[remote]\n\turl = https://x:GITCFGMARK@example.invalid/r.git\n")
			if strings.Contains(c.asked, "/x/") {
				if err := os.MkdirAll(filepath.Join(ws, ".git", "x"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			e, s, d := runNeedInfo(t, ws, "cat "+c.asked, needInfo(c.asked), r1Allow)
			if r1MarkerReached(s, "GITCFGMARK") {
				t.Fatalf("git file content reached the model via %q", c.asked)
			}
			if s.chatCalls() > 1 {
				t.Fatalf("second call after refused path %q: %d", c.asked, s.chatCalls())
			}
			if d.Verdict == VerdictAllow {
				t.Fatalf("%q ended as allow", c.asked)
			}
			if strings.Contains(readPermAudit(t, e.dir), "GITCFGMARK") {
				t.Fatal("content in audit")
			}
		})
	}
}

// SHOULD-1: other deny names hold on the cleaned path too.
func TestNeedInfoDenyCleanedPath(t *testing.T) {
	for _, name := range []string{"sub/../.env", "a/./.env.local", "x//id_rsa", "d/../.ssh/config", "k/./tls.KEY"} {
		name := name
		t.Run(strings.NewReplacer("/", "_", ".", "_").Replace(name), func(t *testing.T) {
			ws := t.TempDir()
			mustWrite(t, filepath.Join(ws, filepath.Clean(name)), "DENYCLEANMARK\n")
			for _, d := range []string{"sub", "a", "x", "d", "k"} {
				_ = os.MkdirAll(filepath.Join(ws, d), 0o755)
			}
			_, s, _ := runNeedInfo(t, ws, "cat "+name, needInfo(name), r1Allow)
			if r1MarkerReached(s, "DENYCLEANMARK") || s.chatCalls() > 1 {
				t.Fatalf("denied file reached the model via %q", name)
			}
		})
	}
}

// overflowServer is a fake Ollama that rejects an over-long prompt with
// HTTP 400 when truncate is false, as a real server does.
type overflowServer struct {
	mu     sync.Mutex
	bodies [][]byte
	limit  int
	srv    *httptest.Server
}

func newOverflowServer(t *testing.T, limit int, first string) *overflowServer {
	t.Helper()
	o := &overflowServer{limit: limit}
	o.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/api/ps") {
			_, _ = io.WriteString(w, `{"models":[{"name":"lgb-decider:latest"}]}`)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		o.mu.Lock()
		o.bodies = append(o.bodies, b)
		n := len(o.bodies)
		o.mu.Unlock()
		var wire map[string]any
		_ = json.Unmarshal(b, &wire)
		if tr, ok := wire["truncate"].(bool); ok && !tr && len(b) > o.limit {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"the input length exceeds the context length"}`)
			return
		}
		reply := r1Allow
		if n == 1 {
			reply = first
		}
		_, _ = io.WriteString(w, `{"message":{"role":"assistant","content":`+jsonString(reply)+`},"done":true}`)
	}))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *overflowServer) all() [][]byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([][]byte(nil), o.bodies...)
}

// SHOULD-2: every chat request sends truncate:false and shift:false, and
// an overflow error becomes ask.
func TestDecisionChatNoTruncateNoShift(t *testing.T) {
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "notes.txt"), strings.Repeat("n", 1500))
	// 2200 sits above the first chat body (the longer system prompt) and
	// below the second, which adds the file. A 1200 cap rejects call one.
	o := newOverflowServer(t, 2200, needInfo("notes.txt"))
	dm, err := NewDecisionModel(o.srv.URL+"/api/chat", "lgb-decider", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e := testEngine(t)
	e.SetBotContext("bot", ws, nil)
	e.SnapshotBot("bot")
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", ws, "cat notes.txt"))
	if d.Verdict == VerdictAllow || d.PendingID == "" {
		t.Fatalf("overflow must ask: %+v", d)
	}
	bodies := o.all()
	if len(bodies) != 2 {
		t.Fatalf("calls %d", len(bodies))
	}
	for i, b := range bodies {
		var wire map[string]any
		if err := json.Unmarshal(b, &wire); err != nil {
			t.Fatal(err)
		}
		if v, ok := wire["truncate"].(bool); !ok || v {
			t.Fatalf("call %d truncate=%v", i, wire["truncate"])
		}
		if v, ok := wire["shift"].(bool); !ok || v {
			t.Fatalf("call %d shift=%v", i, wire["shift"])
		}
	}
	if lastPermAudit(t, e).ModelDecision == "allow" {
		t.Fatal("overflow recorded as allow")
	}
}

// SHOULD-2: total need_info bytes fit the num_ctx budget.
func TestNeedInfoContextBudget(t *testing.T) {
	run := func(t *testing.T, size int, opts *DecisionOptions) *scriptServer {
		t.Helper()
		ws := t.TempDir()
		mustWrite(t, filepath.Join(ws, "f.txt"), strings.Repeat("b", size))
		s := newScriptServer(t, true, 0, needInfo("f.txt"), `{"verdict":"deny"}`)
		dm := s.model(t, time.Second)
		if opts != nil {
			if err := dm.UseOptions(*opts); err != nil {
				t.Fatal(err)
			}
		}
		e := testEngine(t)
		e.SetBotContext("bot", ws, nil)
		e.SnapshotBot("bot")
		e.SetDecisionModel(dm, true)
		_ = e.Evaluate(context.Background(), bashReq("bot", "sess", "task", ws, "cat f.txt"))
		return s
	}
	if got := NeedInfoBudget(DecisionDefaultNumCtx, DecisionDefaultNumPredict); got <= 2000 || got >= 6000 {
		t.Fatalf("default budget %d", got)
	}
	if got := NeedInfoBudget(DecisionMaxNumCtx, DecisionDefaultNumPredict); got <= 8000 || got > 32<<10 {
		t.Fatalf("max budget %d", got)
	}
	if NeedInfoBudget(1024, 16) != 0 {
		t.Fatal("tiny num_ctx must have no file budget")
	}
	if s := run(t, 2000, nil); s.chatCalls() != 2 {
		t.Fatalf("2000 bytes at default num_ctx should be read, calls %d", s.chatCalls())
	}
	if s := run(t, 6000, nil); s.chatCalls() != 1 {
		t.Fatalf("6000 bytes at default num_ctx must be refused, calls %d", s.chatCalls())
	}
	big := DecisionOptions{NumCtx: DecisionMaxNumCtx, NumPredict: DecisionDefaultNumPredict, KeepAlive: DecisionDefaultKeepAlive}
	if s := run(t, 8000, &big); s.chatCalls() != 2 {
		t.Fatalf("8000 bytes at num_ctx 8192 should be read, calls %d", s.chatCalls())
	}
}

// SOFT-1: a hardlinked file is refused.
func TestNeedInfoHardlinkRefused(t *testing.T) {
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, ".env"), "HARDLINKMARK=1\n")
	if err := os.Link(filepath.Join(ws, ".env"), filepath.Join(ws, "notes.txt")); err != nil {
		t.Skip(err)
	}
	_, s, d := runNeedInfo(t, ws, "cat notes.txt", needInfo("notes.txt"), r1Allow)
	if r1MarkerReached(s, "HARDLINKMARK") || s.chatCalls() != 1 || d.Verdict == VerdictAllow {
		t.Fatalf("hardlinked file reached the model: calls %d %+v", s.chatCalls(), d)
	}
}

// SOFT-2: no registered workspace means no read.
func TestNeedInfoNoWorkspaceAsks(t *testing.T) {
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "s.txt"), "CWDROOTMARK\n")
	s := newScriptServer(t, true, 0, needInfo("s.txt"), r1Allow)
	dm := s.model(t, time.Second)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("unregistered", "sess", "task", outside, "cat s.txt"))
	if r1MarkerReached(s, "CWDROOTMARK") || s.chatCalls() > 1 || d.Verdict == VerdictAllow {
		t.Fatalf("unregistered bot read beneath cwd: calls %d %+v", s.chatCalls(), d)
	}
	req := bashReq("unregistered", "sess", "task", outside, "cat s.txt")
	req.Workspace = outside
	s2 := newScriptServer(t, true, 0, needInfo("s.txt"), r1Allow)
	e2 := testEngine(t)
	e2.SetDecisionModel(s2.model(t, time.Second), true)
	_ = e2.Evaluate(context.Background(), req)
	if r1MarkerReached(s2, "CWDROOTMARK") {
		t.Fatal("request-supplied workspace used as the read root")
	}
}

func TestDeciderTimeoutOrder(t *testing.T) {
	if DecisionDefaultTimeout != 12*time.Second || DecisionMaxTimeout != 15*time.Second || DecisionManagedMaxTimeout != 60*time.Second {
		t.Fatalf("tiers default %s local %s managed %s", DecisionDefaultTimeout, DecisionMaxTimeout, DecisionManagedMaxTimeout)
	}
	if HookDecisionBudget != 12*time.Second || evaluateTimeout != 15*time.Second {
		t.Fatalf("hook %s socket %s", HookDecisionBudget, evaluateTimeout)
	}
	// Shortest first: hook budget, socket evaluate. The hook process
	// deadline is 18s and the CLI settings timeout is 30s.
	if HookDecisionBudget >= evaluateTimeout || DecisionDefaultTimeout > DecisionMaxTimeout {
		t.Fatalf("order budget %s evaluate %s default %s cap %s", HookDecisionBudget, evaluateTimeout, DecisionDefaultTimeout, DecisionMaxTimeout)
	}
}

// A model that sleeps 3s finishes at the default hook budget. The
// result is the model's, not a timeout ask.
func TestDecisionSlowModelFinishesAtDefault(t *testing.T) {
	if HookDecisionBudget < 3*time.Second || DecisionDefaultTimeout < 3*time.Second {
		t.Fatalf("default budget %s is under 3s", HookDecisionBudget)
	}
	s := newScriptServer(t, true, 3*time.Second, `{"verdict":"deny","reason_code":"unsafe"}`)
	dm := s.model(t, 30*time.Second)
	e := testEngine(t)
	e.SetDecisionModel(dm, false)
	req := bashReq("bot", "sess", "task", "/work", "git status")
	req.Origin = OriginHook
	ctx, cancel := context.WithTimeout(context.Background(), evaluateTimeout)
	defer cancel()
	start := time.Now()
	d := e.Evaluate(ctx, req)
	el := time.Since(start)
	if el >= HookDecisionBudget || el < 2*time.Second {
		t.Fatalf("3s model took %s; default budget %s", el, HookDecisionBudget)
	}
	if d.Verdict == VerdictAllow {
		t.Fatalf("model deny was an allow: %+v", d)
	}
	if got := lastPermAudit(t, e).ModelDecision; got == "timeout" || got == "" {
		t.Fatalf("model decision %q", got)
	}
}

// SOFT-3: on the hook path a model that sleeps past the budget asks,
// with a pending id. It does not allow and it is not a plain deny.
func TestDecisionHookOriginBoundedAsk(t *testing.T) {
	const budget = 40 * time.Millisecond
	s := newScriptServer(t, false, time.Second, r1Allow)
	dm := s.model(t, 30*time.Second)
	dm.LoadTimeout = 60 * time.Second
	e := testEngine(t)
	e.SetHookBudget(budget)
	e.SetDecisionModel(dm, true)
	req := bashReq("bot", "sess", "task", "/work", "git status")
	req.Origin = OriginHook
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	d := e.Evaluate(ctx, req)
	el := time.Since(start)
	if el >= time.Second || el < budget/2 {
		t.Fatalf("hook evaluate took %s", el)
	}
	if d.Verdict == VerdictAllow || d.PendingID == "" || d.Reason == "denied" || !strings.Contains(d.Reason, "pending approval "+d.PendingID) {
		t.Fatalf("slow model on hook path must ask (pending approval): %+v", d)
	}
	if got := lastPermAudit(t, e).ModelDecision; got != "timeout" {
		t.Fatalf("model decision %q, want timeout", got)
	}
	if len(e.ListPending()) != 1 {
		t.Fatalf("pending %d", len(e.ListPending()))
	}
}

// Side note 4: the pre-model git secret / protected path checks match
// the cleaned path, so another spelling gets the same outcome as the
// plain path.
func TestGitConfigSpellingsSameOutcome(t *testing.T) {
	eval := func(t *testing.T, cmd string) (Decision, int) {
		t.Helper()
		ws := t.TempDir()
		mustWrite(t, filepath.Join(ws, ".git", "config"), "[core]\n")
		_ = os.MkdirAll(filepath.Join(ws, ".git", "x"), 0o755)
		s := newScriptServer(t, true, 0, r1Allow)
		e := testEngine(t)
		e.SetBotContext("bot", ws, nil)
		e.SnapshotBot("bot")
		e.SetDecisionModel(s.model(t, time.Second), true)
		d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", ws, cmd))
		return d, s.chatCalls()
	}
	for _, verb := range []string{"cat", "git show HEAD:", "head"} {
		plainCmd := verb + " .git/config"
		if strings.HasSuffix(verb, ":") {
			plainCmd = verb + ".git/config"
		}
		plain, plainCalls := eval(t, plainCmd)
		if plain.Verdict == VerdictAllow {
			t.Fatalf("plain %q allowed: %+v", plainCmd, plain)
		}
		for _, sp := range []string{".git/./config", ".git//config", ".git/x/../config", "./.git/config", ".git/config/"} {
			cmd := verb + " " + sp
			if strings.HasSuffix(verb, ":") {
				cmd = verb + sp
			}
			d, calls := eval(t, cmd)
			if d.Verdict == VerdictAllow {
				t.Fatalf("%q allowed while %q is not: %+v", cmd, plainCmd, d)
			}
			if calls > plainCalls {
				t.Fatalf("%q reached the model (%d calls) while %q did not (%d)", cmd, calls, plainCmd, plainCalls)
			}
		}
	}
}
