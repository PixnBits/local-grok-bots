package permbroker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type decisionCapture struct {
	mu    sync.Mutex
	body  []byte
	calls int
}

func (c *decisionCapture) snapshot() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.body...), c.calls
}

func decisionServer(t *testing.T, reply string) (*DecisionModel, *decisionCapture) {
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
	dm, err := NewDecisionModel(srv.URL, "decider", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return dm, cap
}

func TestDecisionModelDisabledMatchesToday(t *testing.T) {
	ctx := context.Background()
	req := bashReq("bot", "sess", "task", "/work", "git status")
	plain := testEngine(t).Evaluate(ctx, req)
	off := testEngine(t)
	got := off.Evaluate(ctx, req)
	if plain.Verdict != got.Verdict || plain.Level != got.Level || plain.Actor != got.Actor || plain.Eligible != got.Eligible || plain.PendingID == "" || got.PendingID == "" {
		t.Fatalf("plain %+v off %+v", plain, got)
	}
	if row := lastPermAudit(t, off); row.Source != "" || row.Actor != "policy" {
		t.Fatalf("audit %+v", row)
	}
	e, ws := readonlyEngine(t, true)
	wantReadonlyAllow(t, e, ws, "cat /work/x")
}

func TestDecisionModelDeny(t *testing.T) {
	dm, cap := decisionServer(t, `{"verdict":"deny","reason_code":"unsafe"}`)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git diff"))
	if d.Verdict != VerdictDeny || d.PendingID != "" || d.Actor != modelAuditSource {
		t.Fatalf("%+v", d)
	}
	row := lastPermAudit(t, e)
	if row.Source != modelAuditSource || row.Decision != VerdictDeny || row.Actor != modelAuditSource || row.ModelDecision != "deny" || !strings.Contains(row.Classifier, "model deny") || !strings.Contains(row.Classifier, "unsafe") {
		t.Fatalf("%+v", row)
	}
	body, calls := cap.snapshot()
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("body %s", body)
	}
	if got["tool"] != "shell" || got["level"] != "low" || got["model"] != "decider" {
		t.Fatalf("%#v", got)
	}
	for _, k := range []string{"env", "raw", "cwd", "contents", "messages"} {
		if _, ok := got[k]; ok {
			t.Fatalf("sent %s in %s", k, body)
		}
	}
}

func TestDecisionModelAsk(t *testing.T) {
	dm, _ := decisionServer(t, `{"verdict":"ask","reason_code":"unsure"}`)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git status"))
	if d.Verdict == VerdictAllow || d.PendingID == "" || d.Actor != modelAuditSource {
		t.Fatalf("%+v", d)
	}
	row := lastPermAudit(t, e)
	if row.Source != modelAuditSource || row.Decision != "ask" || row.Actor != modelAuditSource || row.ModelDecision != "ask" || !strings.Contains(row.Classifier, "unsure") {
		t.Fatalf("%+v", row)
	}
	card := pendingCard(t, e, d.PendingID)
	if card.Advisory.Source != modelAuditSource || card.Advisory.Text != "unsure" {
		t.Fatalf("card %+v", card.Advisory)
	}
}

func TestDecisionModelAllowDowngraded(t *testing.T) {
	dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e, ws := readonlyEngine(t, true)
	e.SetDecisionModel(dm, false)
	d := readonlyEval(e, ws, "cat /work/x")
	if d.Verdict == VerdictAllow || d.PendingID == "" || d.Actor != modelAuditSource {
		t.Fatalf("%+v", d)
	}
	row := lastPermAudit(t, e)
	if row.Source != modelAuditSource || row.Decision != "ask" || !strings.Contains(row.Classifier, "model ask") {
		t.Fatalf("%+v", row)
	}
}

func TestDecisionModelAllowWhenPermitted(t *testing.T) {
	dm, _ := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git status"))
	if d.Verdict != VerdictAllow || d.PendingID != "" || d.Actor != modelAuditSource {
		t.Fatalf("%+v", d)
	}
	row := lastPermAudit(t, e)
	if row.Source != modelAuditSource || row.Decision != VerdictAllow || row.Actor != modelAuditSource || row.ModelDecision != "allow" || !strings.Contains(row.Classifier, "safe") {
		t.Fatalf("%+v", row)
	}
	crit := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "gh auth token"))
	if crit.Verdict == VerdictAllow || crit.PendingID == "" || crit.Actor != modelAuditSource {
		t.Fatalf("critical %+v", crit)
	}
}

func TestDecisionModelFailClosed(t *testing.T) {
	bad := []string{
		`not json`,
		`{"verdict":"allow","extra":1}`,
		`{"verdict":"permit"}`,
		`{"verdict":"ALLOW"}`,
		``,
		`{"message":{"content":"{\"verdict\":\"nope\"}"}}`,
	}
	for _, reply := range bad {
		t.Run(reply, func(t *testing.T) {
			dm, _ := decisionServer(t, reply)
			e, ws := readonlyEngine(t, true)
			e.SetDecisionModel(dm, true)
			d := readonlyEval(e, ws, "cat /work/x")
			if d.Verdict == VerdictAllow || d.PendingID == "" || d.Actor != modelAuditSource {
				t.Fatalf("%+v", d)
			}
			row := lastPermAudit(t, e)
			if row.Source != modelAuditSource || row.Decision != "ask" || !strings.Contains(row.Classifier, "bad json") {
				t.Fatalf("%+v", row)
			}
		})
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w, `{"verdict":"allow"}`)
	}))
	t.Cleanup(slow.Close)
	late, err := NewDecisionModel(slow.URL, "m", 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	e, ws := readonlyEngine(t, true)
	e.SetDecisionModel(late, true)
	if d := readonlyEval(e, ws, "cat /work/x"); d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
		t.Fatalf("timeout %+v", d)
	}
	if row := lastPermAudit(t, e); row.Source != modelAuditSource || !strings.Contains(row.Classifier, "timeout") {
		t.Fatalf("timeout audit %+v", row)
	}

	called := false
	blocked := &DecisionModel{
		Endpoint: "http://example.com/decide",
		Timeout:  time.Second,
		Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			called = true
			return nil, errors.New("dialed")
		})},
	}
	e, ws = readonlyEngine(t, true)
	e.SetDecisionModel(blocked, true)
	if d := readonlyEval(e, ws, "cat /work/x"); d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
		t.Fatalf("public %+v", d)
	}
	if called {
		t.Fatal("dialed a public endpoint")
	}
	if row := lastPermAudit(t, e); row.Source != modelAuditSource || !strings.Contains(row.Classifier, "endpoint") {
		t.Fatalf("public audit %+v", row)
	}

	var hops int
	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		if r.URL.Path == "/decide" {
			http.Redirect(w, r, "http://example.com/steal", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `{"verdict":"allow"}`)
	}))
	t.Cleanup(hop.Close)
	dm, err := NewDecisionModel(hop.URL+"/decide", "m", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e, ws = readonlyEngine(t, true)
	e.SetDecisionModel(dm, true)
	if d := readonlyEval(e, ws, "cat /work/x"); d.Verdict == VerdictAllow || d.Actor != modelAuditSource {
		t.Fatalf("redirect %+v", d)
	}
	if hops != 1 {
		t.Fatalf("hops %d", hops)
	}
	if row := lastPermAudit(t, e); row.Source != modelAuditSource || !strings.Contains(row.Classifier, "status") {
		t.Fatalf("redirect audit %+v", row)
	}

	if _, err := NewDecisionModel("http://192.168.1.1/decide", "m", 0); !errors.Is(err, ErrDecisionEndpoint) {
		t.Fatalf("lan %v", err)
	}
}

func TestParseDecisionVerdict(t *testing.T) {
	ok := []struct {
		body, verdict, code string
	}{
		{body: `{"verdict":"allow"}`, verdict: "allow"},
		{body: `{"verdict":"ask","reason_code":"unsure"}`, verdict: "ask", code: "unsure"},
		{body: `{"verdict":"deny","reason_code":"unsafe"}`, verdict: "deny", code: "unsafe"},
		{body: `{"reason_code":"safe","verdict":"allow"}`, verdict: "allow", code: "safe"},
		{body: `{"verdict":"ask","reason_code":"injection"}`, verdict: "ask", code: "injection"},
		{body: "  {\"verdict\":\"deny\"}\n", verdict: "deny"},
		{body: `{"model":"lgb-decider","message":{"role":"assistant","content":"{\"verdict\":\"deny\",\"reason_code\":\"unsafe\"}"},"done":true}`, verdict: "deny", code: "unsafe"},
		{body: `{"message":{"content":"  {\"verdict\":\"allow\",\"reason_code\":\"safe\"}  "}}`, verdict: "allow", code: "safe"},
	}
	for _, tc := range ok {
		verdict, code, err := parseDecisionBody([]byte(tc.body))
		if err != nil || verdict != tc.verdict || code != tc.code {
			t.Fatalf("%s => %q %q %v", tc.body, verdict, code, err)
		}
	}
	bad := []string{
		`{"verdict":"allow","note":1}`,
		`{"verdict":"allow"}{}`,
		`{"verdict":"allow"} {"verdict":"deny"}`,
		`{"verdict":"permit"}`,
		`{"verdict":"ALLOW"}`,
		`{"reason_code":"safe"}`,
		`{}`,
		`{"verdict":"allow","reason_code":"fine"}`,
		`{"verdict":"allow","reason_code":""}`,
		`{"verdict":"allow","reason_code":null}`,
		`{"verdict":"allow","reason_code":1}`,
		`{"verdict":"deny","reason_code":"危险"}`,
		`{"verdict":"allo`,
		`{"verdict":"allow","reason_code":"un`,
		`not json`,
		``,
		`{"decision":"allow","reason":"fine"}`,
		`{"verdict":"allow","reason":"fine"}`,
		`{"message":{"content":"{\"verdict\":\"den"}}`,
		`{"message":{"content":""}}`,
		`[]`,
	}
	for _, body := range bad {
		verdict, code, err := parseDecisionBody([]byte(body))
		if err == nil || verdict != "" || code != "" {
			t.Fatalf("%s parsed %q %q err %v", body, verdict, code, err)
		}
	}
}

func TestDecisionModelVerdictUnparseableAsks(t *testing.T) {
	cases := []struct {
		name  string
		reply string
	}{
		{name: "unknown-field", reply: `{"verdict":"allow","note":"fine"}`},
		{name: "trailing-data", reply: `{"verdict":"allow"}{"verdict":"deny"}`},
		{name: "bad-verdict", reply: `{"verdict":"permit"}`},
		{name: "missing-verdict", reply: `{"reason_code":"safe"}`},
		{name: "unknown-reason-code", reply: `{"verdict":"allow","reason_code":"because"}`},
		{name: "cjk-reason-code", reply: `{"verdict":"allow","reason_code":"安全"}`},
		{name: "truncated", reply: `{"verdict":"allow","reason_code":"un`},
		{name: "non-json", reply: `allow`},
		{name: "old-decision-reason", reply: `{"decision":"allow","reason":"fine"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dm, _ := decisionServer(t, tc.reply)
			e, ws := readonlyEngine(t, true)
			e.SetDecisionModel(dm, true)
			d := readonlyEval(e, ws, "cat /work/x")
			if d.Verdict == VerdictAllow || d.PendingID == "" || d.Actor != modelAuditSource {
				t.Fatalf("%+v", d)
			}
			row := lastPermAudit(t, e)
			if row.Decision != "ask" || row.ModelDecision != "bad json" || !strings.Contains(row.Classifier, "bad json") {
				t.Fatalf("%+v", row)
			}
		})
	}
}

func TestDecisionModelRedactsAndTruncates(t *testing.T) {
	cap := &decisionCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		cap.mu.Lock()
		cap.body = append([]byte(nil), b...)
		cap.calls++
		cap.mu.Unlock()
		_, _ = io.WriteString(w, `{"message":{"role":"assistant","content":"{\"verdict\":\"deny\",\"reason_code\":\"unsafe\"}"},"done":true}`)
	}))
	t.Cleanup(srv.Close)
	dm, err := NewDecisionModel(srv.URL+"/api/chat", "small", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	e.NoteUserText("bot", "task", "sk-abcdefghijklmnopqrst "+strings.Repeat("U", 400)+"ENDMARKER")
	e.SetBotDescription("bot", strings.Repeat("B", 400)+"BOTEND")
	longArg := strings.Repeat("x", 280) + "TAILMARKER"
	var words []string
	words = append(words, "echo", "--token=secret-token", longArg)
	for i := 0; i < 40; i++ {
		words = append(words, "w"+itoa(i))
	}
	d := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", strings.Join(words, " ")))
	if d.Verdict != VerdictDeny {
		t.Fatalf("%+v", d)
	}
	body, calls := cap.snapshot()
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	text := string(body)
	for _, secret := range []string{"secret-token", "sk-abcdefghijklmnopqrst", "ENDMARKER", "BOTEND", "TAILMARKER", "file-contents", "w39"} {
		if strings.Contains(text, secret) {
			t.Fatalf("leaked %s in %s", secret, text)
		}
	}
	var wire struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Think    bool   `json:"think"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("wire %s", body)
	}
	if wire.Model != "small" || wire.Stream || wire.Think || len(wire.Messages) != 2 || wire.Messages[0].Role != "system" || wire.Messages[1].Role != "user" {
		t.Fatalf("%+v", wire)
	}
	if len(wire.Messages[0].Content) == 0 || len(wire.Messages[0].Content) > len(decisionSystemPrompt) || !strings.Contains(wire.Messages[0].Content, "untrusted data") {
		t.Fatalf("prompt %d %q", len(wire.Messages[0].Content), wire.Messages[0].Content)
	}
	var envelope struct {
		Call map[string]any `json:"call"`
	}
	if err := json.Unmarshal([]byte(wire.Messages[1].Content), &envelope); err != nil {
		t.Fatalf("context %s", wire.Messages[1].Content)
	}
	ctx := envelope.Call
	if ctx == nil {
		t.Fatalf("context %s", wire.Messages[1].Content)
	}
	if ctx["truncated"] != true {
		t.Fatalf("context %#v", ctx)
	}
	for _, k := range []string{"env", "raw", "cwd", "contents"} {
		if _, ok := ctx[k]; ok {
			t.Fatalf("sent %s", k)
		}
	}
	argv, _ := ctx["argv"].([]any)
	if len(argv) == 0 || len(argv) > decisionArgMax {
		t.Fatalf("argv %v", argv)
	}
	joined := ""
	for _, a := range argv {
		s, _ := a.(string)
		if len(s) > decisionArgLimit {
			t.Fatalf("arg %d %q", len(s), s)
		}
		joined += " " + s
	}
	if !strings.Contains(joined, "[redacted]") {
		t.Fatalf("argv %v", argv)
	}
	user, _ := ctx["user"].(string)
	bot, _ := ctx["bot"].(string)
	if len(user) > decisionUserLimit || len(bot) > decisionBotLimit || !strings.Contains(user, "[redacted]") || !strings.Contains(bot, "B") {
		t.Fatalf("user %q bot %q", user, bot)
	}

	writeSrv := &decisionCapture{}
	wsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		writeSrv.mu.Lock()
		writeSrv.body = append([]byte(nil), b...)
		writeSrv.mu.Unlock()
		_, _ = io.WriteString(w, `{"verdict":"deny","reason_code":"unsafe"}`)
	}))
	t.Cleanup(wsrv.Close)
	writeModel, err := NewDecisionModel(wsrv.URL, "decider", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e.SetDecisionModel(writeModel, true)
	raw, _ := json.Marshal(map[string]string{"file_path": "/work/a.go", "contents": "file-contents-SECRET"})
	wd := e.Evaluate(context.Background(), Request{
		BotID: "bot", SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: "/work", ToolName: "Write", ToolInput: raw,
	})
	if wd.Verdict == VerdictAllow {
		t.Fatalf("%+v", wd)
	}
	wrote, _ := writeSrv.snapshot()
	if strings.Contains(string(wrote), "file-contents-SECRET") || strings.Contains(string(wrote), "SECRET") {
		t.Fatalf("sent contents %s", wrote)
	}
	var sent map[string]any
	if err := json.Unmarshal(wrote, &sent); err != nil {
		t.Fatalf("write body %s", wrote)
	}
	if _, ok := sent["contents"]; ok {
		t.Fatalf("contents key %s", wrote)
	}
	paths, _ := sent["paths"].([]any)
	if len(paths) != 1 || paths[0] != "/work/a.go" {
		t.Fatalf("paths %v", paths)
	}
}

func TestDecisionModelDenyRuleAndApprovalWin(t *testing.T) {
	dm, cap := decisionServer(t, `{"verdict":"allow","reason_code":"safe"}`)
	e := testEngine(t)
	e.SetDecisionModel(dm, true)
	if _, err := e.SaveRule(Rule{Effect: EffectDeny, Argv: []string{"git", "status"}, Tool: ToolShell, Scope: ScopeBot, BotID: "bot"}); err != nil {
		t.Fatal(err)
	}
	denied := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git status"))
	if denied.Verdict != VerdictDeny || denied.PendingID != "" || denied.Actor == modelAuditSource {
		t.Fatalf("deny %+v", denied)
	}
	if _, calls := cap.snapshot(); calls != 0 {
		t.Fatalf("deny called the model %d", calls)
	}
	if _, err := e.SaveRule(Rule{Effect: EffectAsk, Argv: []string{"git", "diff"}, Tool: ToolShell, Scope: ScopeBot, BotID: "bot"}); err != nil {
		t.Fatal(err)
	}
	asked := e.Evaluate(context.Background(), bashReq("bot", "sess", "task", "/work", "git diff"))
	if asked.Verdict == VerdictAllow || asked.PendingID == "" || asked.Actor == modelAuditSource {
		t.Fatalf("ask rule %+v", asked)
	}
	if _, calls := cap.snapshot(); calls != 0 {
		t.Fatalf("ask rule called the model %d", calls)
	}

	askModel, askCap := decisionServer(t, `{"verdict":"ask","reason_code":"unsure"}`)
	again := testEngine(t)
	again.SetDecisionModel(askModel, true)
	req := bashReq("bot", "sess", "task", "/work", "git status")
	first := again.Evaluate(context.Background(), req)
	if first.PendingID == "" || first.Actor != modelAuditSource {
		t.Fatalf("first %+v", first)
	}
	if err := again.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	second := again.Evaluate(context.Background(), req)
	if second.Verdict != VerdictAllow || second.Actor != "human" {
		t.Fatalf("retry %+v", second)
	}
	if _, calls := askCap.snapshot(); calls != 1 {
		t.Fatalf("approval called the model %d", calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [4]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
