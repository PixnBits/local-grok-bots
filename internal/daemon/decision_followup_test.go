package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/config"
	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

type followupDecider struct {
	mu    sync.Mutex
	calls int
	reply string
	delay time.Duration
	srv   *httptest.Server
}

func newFollowupDecider(t *testing.T, reply string, delay time.Duration) *followupDecider {
	t.Helper()
	f := &followupDecider{reply: reply, delay: delay}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		f.mu.Lock()
		f.calls++
		delay := f.delay
		f.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, f.reply)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *followupDecider) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func followupDecisionStanza(endpoint string) string {
	return "[cli.permission]\nbroker = \"hook\"\n[cli.permission.decision_model]\nenabled = true\nendpoint = \"" + endpoint + "\"\nmodel = \"decider\"\n"
}

// CISO #69 r2 SOFT: a path-overlap reload error must clear the decider,
// like every other failVoice path.
func TestPolicyOverlapClearsDecider(t *testing.T) {
	clearPolicyEnv(t)
	f := newFollowupDecider(t, `{"verdict":"deny","reason_code":"unsafe"}`, 0)
	dir := t.TempDir()
	home := t.TempDir()
	path := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(path, []byte(homePolicy(home)+followupDecisionStanza(f.srv.URL)), 0o644); err != nil {
		t.Fatal(err)
	}
	app, err := overlapOpen(t, config.Config{DataDir: dir, PolicyPath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Shutdown)
	_ = app.broker.Evaluate(context.Background(), decisionWiringReq("bot", "git status"))
	if f.n() != 1 {
		t.Fatalf("decider not installed, calls %d", f.n())
	}
	target := filepath.Join(dir, adminTokenFile)
	if err := os.WriteFile(target, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(homePolicy(link)+followupDecisionStanza(f.srv.URL)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := app.policyNow(); err == nil || err.Error() != dataDirHomeErr(link) {
		t.Fatalf("reload %v", err)
	}
	d := app.broker.Evaluate(context.Background(), decisionWiringReq("bot", "git status"))
	if f.n() != 1 {
		t.Fatalf("overlap error left the decider installed, calls %d", f.n())
	}
	if d.Verdict == permbroker.VerdictAllow {
		t.Fatalf("%+v", d)
	}
	if app.pol().DecisionEnabled {
		t.Fatal("policy still shows decider enabled")
	}
}

// Managed policy may raise the per-call timeout past 2s at startup and on
// setPol, and explain is plumbed through.
func TestDecisionManagedTimeoutAndExplainWiring(t *testing.T) {
	clearPolicyEnv(t)
	f := newFollowupDecider(t, `{"verdict":"deny","reason_code":"unsafe","reason":"why"}`, 2500*time.Millisecond)
	dir := shortTempDir(t)
	if err := chmodDataDir(dir); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.toml")
	writePolicyFile(t, policyPath, decisionWiringPolicy(f.srv.URL)+"explain = true\n")
	managed := filepath.Join(dir, "managed.toml")
	writePolicyFile(t, managed, "[cli.permission.decision_model]\ntimeout = \"10s\"\nload_timeout = \"20s\"\n")
	t.Setenv("MANAGED_POLICY", managed)
	app, err := New(config.Config{
		DataDir: dir, BindAddr: "127.0.0.1:0", OllamaURL: "http://127.0.0.1:9",
		Model: "test-model", Version: "0.1.0", PolicyPath: policyPath,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.noGrokProxy = true
	t.Cleanup(app.Shutdown)
	if p := app.pol(); p.DecisionTimeout != 10*time.Second || p.DecisionLoadTimeout != 20*time.Second || !p.DecisionExplain {
		t.Fatalf("policy timeout=%s load=%s explain=%v", p.DecisionTimeout, p.DecisionLoadTimeout, p.DecisionExplain)
	}
	d := app.broker.Evaluate(context.Background(), decisionWiringReq("bot", "git status"))
	if d.Verdict != permbroker.VerdictDeny {
		t.Fatalf("startup clamped the managed timeout or dropped explain: %+v", d)
	}
	p := app.pol()
	p.DecisionExplain = false
	app.setPol(p)
	d = app.broker.Evaluate(context.Background(), decisionWiringReq("bot", "git status"))
	// An ask is VerdictDeny with a pending id. A model deny has no pending id.
	if d.Verdict == permbroker.VerdictAllow || d.PendingID == "" {
		t.Fatalf("explain off must reject a reason field: %+v", d)
	}
	if f.n() != 2 {
		t.Fatalf("calls %d", f.n())
	}
}
