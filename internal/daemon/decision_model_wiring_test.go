package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/config"
	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

func decisionWiringPolicy(endpoint string) string {
	return `
[backend]
backend = "ollama"
[cli.permission]
broker = "hook"
[cli.permission.decision_model]
enabled = true
endpoint = "` + endpoint + `"
model = "decider"
timeout = "2s"
`
}

func decisionWiringReq(bot, cmd string) permbroker.Request {
	raw, _ := json.Marshal(map[string]string{"command": cmd})
	return permbroker.Request{
		BotID: bot, SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: "/work", ToolName: "Bash", ToolInput: raw,
	}
}

func TestDecisionModelDaemonWiring(t *testing.T) {
	clearPolicyEnv(t)

	var mu sync.Mutex
	var calls int
	var lastBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		lastBody = append([]byte(nil), b...)
		calls++
		mu.Unlock()
		_, _ = io.WriteString(w, `{"verdict":"allow","reason_code":"safe"}`)
	}))
	t.Cleanup(srv.Close)

	dir := shortTempDir(t)
	if err := chmodDataDir(dir); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.toml")

	writePolicyFile(t, policyPath, decisionWiringPolicy("http://example.com/decide"))
	_, err := New(config.Config{
		DataDir: dir, BindAddr: "127.0.0.1:0", OllamaURL: "http://127.0.0.1:9",
		Model: "test-model", Version: "0.1.0", PolicyPath: policyPath,
	}, nil)
	if err == nil || !errors.Is(err, permbroker.ErrDecisionEndpoint) {
		t.Fatalf("startup bad endpoint err=%v", err)
	}

	writePolicyFile(t, policyPath, decisionWiringPolicy(srv.URL))
	app, err := New(config.Config{
		DataDir: dir, BindAddr: "127.0.0.1:0", OllamaURL: "http://127.0.0.1:9",
		Model: "test-model", Version: "0.1.0", PolicyPath: policyPath,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.noGrokProxy = true
	t.Cleanup(app.Shutdown)

	bot, err := app.st.CreateBot("Ada", "unique-bot-desc-r1", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	app.noteBotDescription(bot.ID, bot.Description)
	d := app.broker.Evaluate(context.Background(), decisionWiringReq(bot.ID, "git status"))
	if d.Verdict == permbroker.VerdictAllow {
		t.Fatalf("startup allow %+v", d)
	}
	mu.Lock()
	gotCalls, body := calls, string(lastBody)
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("startup calls %d", gotCalls)
	}
	if !strings.Contains(body, "unique-bot-desc-r1") {
		t.Fatalf("noteBotDescription not sent to model: %s", body)
	}

	p := app.pol()
	p.DecisionEnabled = false
	app.setPol(p)
	_ = app.broker.Evaluate(context.Background(), decisionWiringReq(bot.ID, "git status"))
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("setPol disable calls %d", gotCalls)
	}

	p = app.pol()
	p.DecisionEnabled = true
	p.DecisionEndpoint = srv.URL
	p.DecisionModel = "decider"
	p.DecisionTimeout = 2 * time.Second
	app.setPol(p)
	_ = app.broker.Evaluate(context.Background(), decisionWiringReq(bot.ID, "git status"))
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("setPol enable calls %d", gotCalls)
	}

	p = app.pol()
	p.DecisionEndpoint = "http://example.com/decide"
	app.setPol(p)
	_ = app.broker.Evaluate(context.Background(), decisionWiringReq(bot.ID, "git status"))
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("setPol bad endpoint calls %d", gotCalls)
	}

	p = app.pol()
	p.DecisionEnabled = true
	p.DecisionEndpoint = srv.URL
	p.DecisionModel = "decider"
	p.DecisionTimeout = 2 * time.Second
	app.setPol(p)
	_ = app.broker.Evaluate(context.Background(), decisionWiringReq(bot.ID, "git status"))
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 3 {
		t.Fatalf("reinstall calls %d", gotCalls)
	}

	writePolicyFile(t, policyPath, decisionWiringPolicy("http://example.com/decide"))
	if _, err := app.policyNow(); err == nil || !errors.Is(err, permbroker.ErrDecisionEndpoint) {
		t.Fatalf("reload bad endpoint err=%v", err)
	}
	_ = app.broker.Evaluate(context.Background(), decisionWiringReq(bot.ID, "git status"))
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 3 {
		t.Fatalf("reload bad endpoint left decider installed, calls %d", gotCalls)
	}
}
