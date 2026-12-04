package permission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/audit"
	"github.com/PixnBits/local-grok-bots/internal/policy"
)

func TestRuleMatch(t *testing.T) {
	if !ruleMatches("Bash(git status*)", "Bash", "git status -sb") {
		t.Fatal("status pattern should match")
	}
	if ruleMatches("Bash(git status*)", "Bash", "git diff") {
		t.Fatal("status pattern matched diff")
	}
	if !ruleMatches("Read", "read", "") {
		t.Fatal("bare tool name should match any args")
	}
	if ruleMatches("Bash", "Read", "") {
		t.Fatal("bash matched read")
	}
	if !ruleMatches("mcp__*", "mcp__srv__tool", "") {
		t.Fatal("tool glob missed")
	}
	if ruleMatches("Bash(git status*)", "Bash", "") {
		t.Fatal("scoped rule matched an empty command")
	}
}

func TestEvaluateOrder(t *testing.T) {
	req := Request{ID: "1", RunID: "run", BotID: "bot", SessionID: "sess", Tool: "Bash", Args: map[string]any{"command": "git status"}}
	bypass := policy.Permission{
		Mode:          "bypassPermissions",
		Allow:         []string{"Bash(git status*)", "Read"},
		Deny:          []string{"Bash(rm *)"},
		Ask:           []string{"Bash(git push*)"},
		UIPrompts:     true,
		PromptTimeout: time.Second,
	}

	t.Run("hook deny beats mode and allow", func(t *testing.T) {
		b := New(Options{})
		b.AddHook(func(Request) HookResult { return HookResult{Decision: "deny", Rule: "hook-deny"} })
		out := b.Evaluate(context.Background(), bypass, req)
		if out.Decision != Deny || out.Source != "hook" || out.Rule != "hook-deny" || out.Behavior != "deny" {
			t.Fatalf("%+v", out)
		}
	})

	t.Run("deny rule beats hook allow and bypass", func(t *testing.T) {
		b := New(Options{})
		b.AddHook(func(Request) HookResult { return HookResult{Decision: "allow", Rule: "hook-allow"} })
		rm := req
		rm.Args = map[string]any{"command": "rm -rf /tmp/x"}
		out := b.Evaluate(context.Background(), bypass, rm)
		if out.Decision != Deny || out.Source != "policy" || out.Rule != "Bash(rm *)" {
			t.Fatalf("%+v", out)
		}
	})

	t.Run("ask beats bypass and allow", func(t *testing.T) {
		b := New(Options{UIPresent: func(string) bool { return false }})
		push := req
		push.Args = map[string]any{"command": "git push origin"}
		pol := bypass
		pol.Allow = append(pol.Allow, "Bash(git push*)")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		out := b.Evaluate(ctx, pol, push)
		if out.Decision != Deny || out.Source != "cancel" || out.Rule != "Bash(git push*)" || out.Behavior != "deny" {
			t.Fatalf("ask fell through to allow: %+v", out)
		}
	})

	t.Run("hook allow beats mode", func(t *testing.T) {
		b := New(Options{UIPresent: func(string) bool { return false }})
		b.AddHook(func(Request) HookResult { return HookResult{Decision: "allow", Rule: "hook-allow"} })
		pol := policy.Permission{Mode: "default", UIPrompts: true}
		out := b.Evaluate(context.Background(), pol, req)
		if out.Decision != Allow || out.Source != "hook" || out.Rule != "hook-allow" || out.Behavior != "allow" {
			t.Fatalf("%+v", out)
		}
	})

	t.Run("mode beats allow and canUseTool", func(t *testing.T) {
		b := New(Options{UIPresent: func(string) bool { return false }})
		pol := policy.Permission{Mode: "always-allow", UIPrompts: true}
		out := b.Evaluate(context.Background(), pol, req)
		if out.Decision != Allow || out.Source != "policy" || out.Rule != "always-allow" {
			t.Fatalf("%+v", out)
		}
	})

	t.Run("allow beats canUseTool", func(t *testing.T) {
		b := New(Options{UIPresent: func(string) bool { return false }})
		pol := policy.Permission{Mode: "default", Allow: []string{"Bash(git status*)"}, UIPrompts: true}
		out := b.Evaluate(context.Background(), pol, req)
		if out.Decision != Allow || out.Source != "policy" || out.Rule != "Bash(git status*)" {
			t.Fatalf("%+v", out)
		}
	})

	t.Run("canUseTool is last", func(t *testing.T) {
		b := New(Options{UIPresent: func(string) bool { return false }})
		pol := policy.Permission{Mode: "default", Allow: []string{"Read"}, UIPrompts: true, PromptTimeout: 20 * time.Millisecond}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		out := b.Evaluate(ctx, pol, req)
		if out.Decision != Deny || out.Source != "cancel" || out.Behavior != "deny" {
			t.Fatalf("%+v", out)
		}
	})
}

// A request waits for an answer whether or not a page is attached right
// now. Pending lists it for a page that opens later. Only ui_prompts = false
// denies at once.
func TestNoPageStaysPending(t *testing.T) {
	req := Request{RunID: "run", BotID: "bot", Tool: "Bash", Args: map[string]any{"command": "ls"}}
	var mu sync.Mutex
	var events []string
	b := New(Options{
		UIPresent: func(string) bool { return false },
		Publish: func(_, event string, _ any) {
			mu.Lock()
			events = append(events, event)
			mu.Unlock()
		},
	})
	done := make(chan Outcome, 1)
	go func() {
		done <- b.Evaluate(context.Background(), policy.Permission{UIPrompts: true, PromptTimeout: 10 * time.Second}, req)
	}()
	var list []map[string]any
	for i := 0; i < 200 && len(list) == 0; i++ {
		list = b.Pending("bot")
		time.Sleep(5 * time.Millisecond)
	}
	if len(list) != 1 || list[0]["tool"] != "Bash" || list[0]["run_id"] != "run" || list[0]["pending_since"] == "" || list[0]["created_at"] == "" {
		t.Fatalf("pending %v", list)
	}
	if _, ok := list[0]["deadline"]; ok {
		t.Fatalf("deadline %#v", list[0]["deadline"])
	}
	if len(b.Pending("other")) != 0 || b.PendingCounts()["bot"] != 1 {
		t.Fatalf("counts %v", b.PendingCounts())
	}
	id, _ := list[0]["id"].(string)
	select {
	case out := <-done:
		t.Fatalf("resolved without an answer: %+v", out)
	case <-time.After(100 * time.Millisecond):
	}
	if err := b.DecideFor("bot", "run", id, AllowOnce); err != nil {
		t.Fatal(err)
	}
	out := <-done
	if out.Decision != AllowOnce || out.Source != "ui" || out.Behavior != "allow" {
		t.Fatalf("%+v", out)
	}
	if err := b.DecideFor("bot", "run", id, Deny); err != ErrDecided {
		t.Fatalf("second answer %v", err)
	}
	if len(b.Pending("")) != 0 {
		t.Fatal("still pending")
	}
	mu.Lock()
	got := strings.Join(events, ",")
	mu.Unlock()
	if got != "permission_request,permission_decision" {
		t.Fatalf("events %s", got)
	}
	off := b.Evaluate(context.Background(), policy.Permission{UIPrompts: false}, req)
	if off.Source != "no_ui" || off.Decision != Deny {
		t.Fatalf("prompts off: %+v", off)
	}
}

func TestPromptTimeoutRemindsAndStaysPending(t *testing.T) {
	var mu sync.Mutex
	var reminders []map[string]any
	var decisions int
	b := New(Options{
		UIPresent: func(string) bool { return true },
		Publish: func(_, event string, payload any) {
			m, _ := payload.(map[string]any)
			mu.Lock()
			defer mu.Unlock()
			switch event {
			case "permission_reminder":
				reminders = append(reminders, m)
			case "permission_decision":
				decisions++
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Outcome, 1)
	go func() {
		done <- b.Evaluate(ctx, policy.Permission{UIPrompts: true, PromptTimeout: 40 * time.Millisecond}, Request{
			ID: "stay", RunID: "run", BotID: "bot", Tool: "Bash",
		})
	}()
	waitForPending(t, b, "stay")
	time.Sleep(120 * time.Millisecond)
	if len(b.Pending("bot")) != 1 {
		t.Fatal("card denied on prompt timeout")
	}
	mu.Lock()
	n := len(reminders)
	first := reminders
	mu.Unlock()
	if n != 1 || first[0]["id"] != "stay" || first[0]["run_id"] != "run" || first[0]["bot_id"] != "bot" || first[0]["pending_since"] == "" {
		t.Fatalf("reminder %#v", first)
	}
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	n = len(reminders)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("spam reminders %d", n)
	}
	if err := b.DecideFor("bot", "run", "stay", AllowOnce); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		if out.Decision != AllowOnce || out.Behavior != "allow" || out.Source != "ui" {
			t.Fatalf("%+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late approve did not return")
	}
	mu.Lock()
	defer mu.Unlock()
	if decisions != 1 {
		t.Fatalf("decisions %d", decisions)
	}
}

func TestPromptReminderPublishesOnce(t *testing.T) {
	var mu sync.Mutex
	var n int
	b := New(Options{
		UIPresent: func(string) bool { return true },
		Publish: func(_, event string, _ any) {
			if event != "permission_reminder" {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Outcome, 1)
	go func() {
		done <- b.Evaluate(ctx, policy.Permission{UIPrompts: true, PromptTimeout: 40 * time.Millisecond}, Request{
			ID: "once", RunID: "run", BotID: "bot", Tool: "Bash",
		})
	}()
	waitForPending(t, b, "once")
	b.mu.Lock()
	w := b.pending["once"]
	b.mu.Unlock()
	if w == nil {
		t.Fatal("missing card")
	}
	b.remindOnce(w)
	time.Sleep(120 * time.Millisecond)
	b.remindOnce(w)
	mu.Lock()
	got := n
	mu.Unlock()
	if got != 1 {
		t.Fatalf("reminders %d", got)
	}
	if len(b.Pending("bot")) != 1 {
		t.Fatal("card resolved")
	}
	if err := b.DecideFor("bot", "run", "once", AllowOnce); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		if out.Decision != AllowOnce || out.Behavior != "allow" || out.Source != "ui" {
			t.Fatalf("%+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("approve did not return")
	}
}

func TestPersistCardOutlivesPromptTimeout(t *testing.T) {
	b := New(Options{UIPresent: func(string) bool { return true }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Outcome, 1)
	go func() {
		done <- b.Evaluate(ctx, policy.Permission{UIPrompts: true, PromptTimeout: 40 * time.Millisecond}, Request{
			RunID: "run", BotID: "bot", Tool: "git_push", ForceAsk: true, Persist: true,
		})
	}()
	var id string
	deadline := time.Now().Add(2 * time.Second)
	for id == "" && time.Now().Before(deadline) {
		for _, item := range b.Pending("bot") {
			if item["persistent"] != true {
				t.Errorf("persistent %#v", item["persistent"])
			}
			if _, ok := item["deadline"]; ok {
				t.Errorf("deadline %#v", item["deadline"])
			}
			if item["pending_since"] == "" || item["created_at"] == "" {
				t.Errorf("age %#v", item)
			}
			id, _ = item["id"].(string)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("no card")
	}
	time.Sleep(120 * time.Millisecond)
	if len(b.Pending("bot")) != 1 {
		t.Fatal("persistent card expired")
	}
	if err := b.DecideFor("bot", "run", id, AllowOnce); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		if out.Decision != AllowOnce || out.Behavior != "allow" {
			t.Fatalf("%+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("evaluate did not return")
	}
}

func TestLateAnswerVsCancel(t *testing.T) {
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("race-%d", i)
		b := New(Options{UIPresent: func(string) bool { return true }})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan Outcome, 1)
		go func() {
			done <- b.Evaluate(ctx, policy.Permission{UIPrompts: true, PromptTimeout: time.Minute}, Request{
				ID: id, RunID: "run", BotID: "bot", Tool: "Bash",
			})
		}()
		waitForPending(t, b, id)
		var wg sync.WaitGroup
		var decideErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			decideErr = b.DecideFor("bot", "run", id, AllowOnce)
		}()
		go func() {
			defer wg.Done()
			cancel()
		}()
		wg.Wait()
		var out Outcome
		select {
		case out = <-done:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("evaluate did not return on %s", id)
		}
		cancel()
		if len(b.Pending("")) != 0 {
			t.Fatalf("still pending after %s", id)
		}
		allowed := out.Decision == AllowOnce && out.Source == "ui" && out.Behavior == "allow"
		cancelled := out.Decision == Deny && out.Source == "cancel" && out.Behavior == "deny"
		if !allowed && !cancelled {
			t.Fatalf("%s %+v", id, out)
		}
		if allowed && decideErr != nil {
			t.Fatalf("%s decide %v", id, decideErr)
		}
		if cancelled && decideErr != nil && !errors.Is(decideErr, ErrDecided) {
			t.Fatalf("%s decide %v out %+v", id, decideErr, out)
		}
		if err := b.DecideFor("bot", "run", id, Deny); !errors.Is(err, ErrDecided) {
			t.Fatalf("%s second %v", id, err)
		}
	}
}

func TestPendingOrdersByPendingSince(t *testing.T) {
	var mu sync.Mutex
	n := 0
	b := New(Options{Now: func() time.Time {
		mu.Lock()
		n++
		step := n
		mu.Unlock()
		return time.Date(2026, 1, 2, 0, 0, step, 0, time.UTC)
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := func(id, tool string) {
		t.Helper()
		go func() {
			b.Evaluate(ctx, policy.Permission{UIPrompts: true, PromptTimeout: time.Minute}, Request{
				ID: id, RunID: "run", BotID: "bot", Tool: tool,
			})
		}()
		waitForPending(t, b, id)
	}
	start("b", "Bash")
	start("a", "Read")
	list := b.Pending("bot")
	if len(list) != 2 || list[0]["id"] != "b" || list[1]["id"] != "a" {
		t.Fatalf("order %#v", []any{list[0]["id"], list[1]["id"], list[0]["pending_since"], list[1]["pending_since"]})
	}
}

func TestCancelDenies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := New(Options{UIPresent: func(string) bool { return true }})
	out := b.Evaluate(ctx, policy.Permission{UIPrompts: true, PromptTimeout: time.Minute}, Request{
		RunID: "run", BotID: "bot", Tool: "Bash",
	})
	if out.Source != "cancel" || out.Decision != Deny {
		t.Fatalf("%+v", out)
	}
}

func TestAllowSessionRefusedWithoutManagedPolicy(t *testing.T) {
	b := New(Options{UIPresent: func(string) bool { return true }})
	req := Request{ID: "req-1", RunID: "run", BotID: "bot", SessionID: "sess", Tool: "Bash", Args: map[string]any{"command": "ls"}}
	done := make(chan Outcome, 1)
	go func() {
		done <- b.Evaluate(context.Background(), policy.Permission{UIPrompts: true, PromptTimeout: time.Second, AllowSessionGrants: false}, req)
	}()
	waitForPending(t, b, "req-1")
	if err := b.DecideFor("bot", "run", "req-1", AllowSession); !errors.Is(err, ErrSessionGrant) {
		t.Fatalf("session grant err %v", err)
	}
	if err := b.DecideFor("other", "run", "req-1", Deny); !errors.Is(err, ErrMismatch) {
		t.Fatalf("mismatch err %v", err)
	}
	if err := b.DecideFor("bot", "run", "missing", Deny); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing err %v", err)
	}
	if err := b.DecideFor("bot", "run", "req-1", "allow"); !errors.Is(err, ErrDecision) {
		t.Fatalf("bad decision %v", err)
	}
	if err := b.DecideFor("bot", "run", "req-1", Deny); err != nil {
		t.Fatal(err)
	}
	out := <-done
	if out.Source != "ui" || out.Decision != Deny || out.Behavior != "deny" {
		t.Fatalf("%+v", out)
	}
	fresh := New(Options{})
	if err := fresh.DecideFor("bot", "run", "req-1", AllowOnce); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restart still had the request: %v", err)
	}
}

func TestAllowSessionRemembersTool(t *testing.T) {
	b := New(Options{UIPresent: func(string) bool { return true }})
	req := Request{ID: "req-2", RunID: "run", BotID: "bot", SessionID: "sess", Tool: "Bash"}
	done := make(chan Outcome, 1)
	go func() {
		done <- b.Evaluate(context.Background(), policy.Permission{UIPrompts: true, PromptTimeout: time.Second, AllowSessionGrants: true}, req)
	}()
	waitForPending(t, b, "req-2")
	if err := b.DecideFor("bot", "run", "req-2", AllowSession); err != nil {
		t.Fatal(err)
	}
	out := <-done
	if out.Decision != AllowSession || out.Behavior != "allow" || out.Source != "ui" {
		t.Fatalf("first %+v", out)
	}
	again := b.Evaluate(context.Background(), policy.Permission{UIPrompts: true}, Request{
		RunID: "run-2", BotID: "bot", SessionID: "sess", Tool: "bash",
	})
	if again.Decision != Allow || again.Source != "ui" || again.Rule != "session" {
		t.Fatalf("grant %+v", again)
	}
	blocked := b.Evaluate(context.Background(), policy.Permission{Deny: []string{"Bash"}}, Request{
		RunID: "run-3", BotID: "bot", SessionID: "sess", Tool: "Bash",
	})
	if blocked.Source != "policy" || blocked.Decision != Deny {
		t.Fatalf("deny did not beat the session grant: %+v", blocked)
	}
}

func TestSessionGrantOneTarget(t *testing.T) {
	ws := t.TempDir()
	mustFile(t, ws, "a.txt")
	mustFile(t, ws, "b.txt")
	b := New(Options{UIPresent: func(string) bool { return true }})
	approve := func(id, tool string, args map[string]any) {
		t.Helper()
		done := make(chan Outcome, 1)
		go func() {
			done <- b.Evaluate(context.Background(), policy.Permission{UIPrompts: true, PromptTimeout: time.Second, AllowSessionGrants: true}, Request{
				ID: id, RunID: "run", BotID: "bot", SessionID: "sess", Tool: tool, Workspace: ws, Args: args,
			})
		}()
		waitForPending(t, b, id)
		if err := b.DecideFor("bot", "run", id, AllowSession); err != nil {
			t.Fatal(err)
		}
		out := <-done
		if out.Decision != AllowSession || out.Source != "ui" {
			t.Fatalf("approve %+v", out)
		}
	}
	quiet := policy.Permission{UIPrompts: false}
	approve("c1", "Bash", map[string]any{"command": "pwd"})
	same := b.Evaluate(context.Background(), quiet, Request{
		RunID: "run-2", BotID: "bot", SessionID: "sess", Tool: "bash", Workspace: ws,
		Args: map[string]any{"command": "pwd"},
	})
	if same.Decision != Allow || same.Source != "ui" || same.Rule != "session" {
		t.Fatalf("same command %+v", same)
	}
	otherCmd := b.Evaluate(context.Background(), quiet, Request{
		RunID: "run-3", BotID: "bot", SessionID: "sess", Tool: "Bash", Workspace: ws,
		Args: map[string]any{"command": "ls"},
	})
	if otherCmd.Decision == Allow || otherCmd.Source == "ui" {
		t.Fatalf("other command %+v", otherCmd)
	}
	otherSess := b.Evaluate(context.Background(), quiet, Request{
		RunID: "run-4", BotID: "bot", SessionID: "other", Tool: "Bash", Workspace: ws,
		Args: map[string]any{"command": "pwd"},
	})
	if otherSess.Decision == Allow {
		t.Fatalf("other session %+v", otherSess)
	}
	approve("p1", "Read", map[string]any{"file_path": "a.txt"})
	samePath := b.Evaluate(context.Background(), quiet, Request{
		RunID: "run-5", BotID: "bot", SessionID: "sess", Tool: "Read", Workspace: ws,
		Args: map[string]any{"file_path": "./a.txt"},
	})
	if samePath.Decision != Allow || samePath.Source != "ui" || samePath.Rule != "session" {
		t.Fatalf("same path %+v", samePath)
	}
	otherPath := b.Evaluate(context.Background(), quiet, Request{
		RunID: "run-6", BotID: "bot", SessionID: "sess", Tool: "Read", Workspace: ws,
		Args: map[string]any{"file_path": "b.txt"},
	})
	if otherPath.Decision == Allow || otherPath.Source == "ui" {
		t.Fatalf("other path %+v", otherPath)
	}
}

func TestAuditRedactsSecretArg(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var saw map[string]any
	b := New(Options{
		Audit: func(fields map[string]any) {
			log.Write(fields)
			saw = fields
		},
	})
	secret := "sk-supersecretvalue12"
	out := b.Evaluate(context.Background(), policy.Permission{Deny: []string{"Bash(echo *)"}}, Request{
		ID: "req", RunID: "run-9", BotID: "bot-9", Tool: "Bash",
		Args: map[string]any{"command": "echo " + secret, "api_key": secret},
	})
	if out.Source != "policy" || out.Decision != Deny || out.Rule != "Bash(echo *)" {
		t.Fatalf("%+v", out)
	}
	for _, key := range []string{"source", "rule", "tool", "arguments", "bot_id", "run_id", "time", "decision"} {
		if saw[key] == nil || saw[key] == "" {
			t.Fatalf("audit field %s missing in %#v", key, saw)
		}
	}
	if saw["source"] != "policy" || saw["tool"] != "Bash" || saw["bot_id"] != "bot-9" || saw["run_id"] != "run-9" || saw["decision"] != Deny {
		t.Fatalf("audit %#v", saw)
	}
	if strings.Contains(saw["arguments"].(string), secret) {
		t.Fatalf("arguments leaked: %s", saw["arguments"])
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), secret) || !strings.Contains(string(body), `"event":"permission_decision"`) {
		t.Fatalf("file %s", body)
	}
	var rec map[string]any
	if err := json.Unmarshal(body, &rec); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339Nano, rec["time"].(string)); err != nil {
		t.Fatal(err)
	}
}

func TestTransportIsRecorded(t *testing.T) {
	var event map[string]any
	var recorded map[string]any
	b := New(Options{
		Publish: func(_, name string, payload any) {
			if name == "permission_decision" {
				event = payload.(map[string]any)
			}
		},
		Audit: func(fields map[string]any) { recorded = fields },
	})
	out := b.Evaluate(context.Background(), policy.Permission{Deny: []string{"Bash"}}, Request{
		RunID: "r", BotID: "b", Tool: "Bash", Transport: "stream_control",
	})
	if out.Decision != Deny || event["transport"] != "stream_control" || recorded["transport"] != "stream_control" {
		t.Fatalf("out %+v event %#v audit %#v", out, event, recorded)
	}
	plain := b.Evaluate(context.Background(), policy.Permission{Deny: []string{"Read"}}, Request{
		RunID: "r", BotID: "b", Tool: "Read",
	})
	if plain.Decision != Deny {
		t.Fatal(plain)
	}
	if _, ok := event["transport"]; ok {
		t.Fatalf("empty transport was recorded: %#v", event)
	}
}

func TestForceAskShowsTheCard(t *testing.T) {
	ws := t.TempDir()
	mustFile(t, ws, "a.txt")
	base := Request{
		RunID: "run", BotID: "bot", Tool: "git_push", Workspace: ws, ForceAsk: true,
		Args: map[string]any{"repo": "acme/widgets", "branch": "feature"},
	}
	card := func(t *testing.T, b *Broker, pol policy.Permission, req Request) Outcome {
		t.Helper()
		if req.ID == "" {
			req.ID = "card"
		}
		done := make(chan Outcome, 1)
		go func() {
			done <- b.Evaluate(context.Background(), pol, req)
		}()
		select {
		case out := <-done:
			t.Fatalf("resolved without a card: %+v", out)
		case <-time.After(80 * time.Millisecond):
		}
		if len(b.Pending(req.BotID)) == 0 {
			t.Fatal("no approval card")
		}
		if err := b.DecideFor(req.BotID, req.RunID, req.ID, AllowOnce); err != nil {
			t.Fatal(err)
		}
		out := <-done
		if out.Behavior != "allow" || out.Source != "ui" || out.Decision != AllowOnce {
			t.Fatalf("card result %+v", out)
		}
		return out
	}

	t.Run("bypass", func(t *testing.T) {
		b := New(Options{})
		card(t, b, policy.Permission{Mode: "bypassPermissions", UIPrompts: true, PromptTimeout: time.Second}, base)
	})
	t.Run("managed allow", func(t *testing.T) {
		b := New(Options{})
		req := base
		req.ID = "allow"
		card(t, b, policy.Permission{Allow: []string{"git_push"}, UIPrompts: true, PromptTimeout: time.Second}, req)
	})
	t.Run("durable allow", func(t *testing.T) {
		b := New(Options{})
		req := Request{
			ID: "read", RunID: "run", BotID: "bot", Tool: "Read", Workspace: ws, ForceAsk: true,
			Args:      map[string]any{"file_path": "a.txt"},
			UserRules: []UserRule{{ID: "r", Effect: "allow", Pattern: "Read(a.txt)"}},
		}
		plain := b.Evaluate(context.Background(), policy.Permission{UIPrompts: false}, Request{
			RunID: "run", BotID: "bot", Tool: "Read", Workspace: ws,
			Args:      map[string]any{"file_path": "a.txt"},
			UserRules: req.UserRules,
		})
		if plain.Decision != Allow || plain.Source != "user" {
			t.Fatalf("durable allow did not match without ForceAsk: %+v", plain)
		}
		card(t, b, policy.Permission{UIPrompts: true, PromptTimeout: time.Second}, req)
	})
	t.Run("session grant", func(t *testing.T) {
		b := New(Options{})
		pol := policy.Permission{UIPrompts: true, PromptTimeout: time.Second, AllowSessionGrants: true}
		first := Request{ID: "s1", RunID: "run", BotID: "bot", Tool: "Bash", Args: map[string]any{"command": "pwd"}}
		done := make(chan Outcome, 1)
		go func() { done <- b.Evaluate(context.Background(), pol, first) }()
		waitForPending(t, b, "s1")
		if err := b.DecideFor("bot", "run", "s1", AllowSession); err != nil {
			t.Fatal(err)
		}
		if out := <-done; out.Decision != AllowSession {
			t.Fatalf("session approve %+v", out)
		}
		again := b.Evaluate(context.Background(), policy.Permission{UIPrompts: false}, first)
		if again.Source != "ui" || again.Rule != "session" {
			t.Fatalf("session grant %+v", again)
		}
		forced := first
		forced.ID = "s2"
		forced.ForceAsk = true
		done2 := make(chan Outcome, 1)
		go func() { done2 <- b.Evaluate(context.Background(), pol, forced) }()
		waitForPending(t, b, "s2")
		if err := b.DecideFor("bot", "run", "s2", AllowSession); !errors.Is(err, ErrSessionGrant) {
			t.Fatalf("allow_session on a forced card: %v", err)
		}
		if len(b.Pending("bot")) == 0 {
			t.Fatal("session refusal closed the card")
		}
		if err := b.DecideFor("bot", "run", "s2", AllowOnce); err != nil {
			t.Fatal(err)
		}
		if out := <-done2; out.Decision != AllowOnce || out.Source != "ui" {
			t.Fatalf("forced card %+v", out)
		}
	})
	t.Run("hook allow", func(t *testing.T) {
		b := New(Options{})
		b.AddHook(func(Request) HookResult { return HookResult{Decision: "allow", Rule: "hook-ok"} })
		req := base
		req.ID = "hook"
		card(t, b, policy.Permission{UIPrompts: true, PromptTimeout: time.Second}, req)
	})
	t.Run("deny still denies", func(t *testing.T) {
		b := New(Options{})
		var saw bool
		b.AddHook(func(Request) HookResult {
			saw = true
			return HookResult{Decision: "deny", Rule: "nope"}
		})
		out := b.Evaluate(context.Background(), policy.Permission{Mode: "bypassPermissions", UIPrompts: true}, base)
		if !saw || out.Decision != Deny || out.Source != "hook" {
			t.Fatalf("hook deny %+v saw=%v", out, saw)
		}
		if len(b.Pending("bot")) != 0 {
			t.Fatal("deny opened a card")
		}
		managedBroker := New(Options{})
		managed := managedBroker.Evaluate(context.Background(), policy.Permission{
			Mode: "bypassPermissions", Deny: []string{"git_push"}, UIPrompts: true,
		}, Request{ID: "d2", RunID: "run", BotID: "bot", Tool: "git_push", ForceAsk: true})
		if managed.Decision != Deny || managed.Source != "policy" || len(managedBroker.Pending("bot")) != 0 {
			t.Fatalf("managed deny %+v", managed)
		}
	})
	t.Run("prompts off", func(t *testing.T) {
		b := New(Options{})
		var saw bool
		b.AddHook(func(Request) HookResult {
			saw = true
			return HookResult{}
		})
		out := b.Evaluate(context.Background(), policy.Permission{Mode: "bypassPermissions", UIPrompts: false}, base)
		if !saw || out.Decision != Deny || out.Source != "no_ui" {
			t.Fatalf("prompts off %+v saw=%v", out, saw)
		}
		if len(b.Pending("bot")) != 0 {
			t.Fatal("prompts off opened a card")
		}
	})
}

func waitForPending(t *testing.T, b *Broker, id string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		_, ok := b.pending[id]
		b.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("request %s was not pending", id)
}
