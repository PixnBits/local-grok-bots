package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
	"github.com/PixnBits/local-grok-bots/internal/policy"
)

func TestInstallDecisionModelSetsStaticAllowFirst(t *testing.T) {
	dir := t.TempDir()
	e, err := permbroker.Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "x"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.SetAutoAllowReadonly(true)
	e.SetBotContext("bot", ws, nil)
	e.SnapshotBot("bot")

	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		calls++
		mu.Unlock()
		_, _ = io.WriteString(w, `{"verdict":"deny","reason_code":"unsafe"}`)
	}))
	t.Cleanup(srv.Close)

	app := &App{broker: e}
	if err := app.installDecisionModel(policy.Policy{
		DecisionStaticAllowFirst: true,
		DecisionEnabled:          true,
		DecisionEndpoint:         srv.URL,
		DecisionModel:            "decider",
		DecisionTimeout:          2 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"command": "cat /work/x"})
	d := e.Evaluate(context.Background(), permbroker.Request{
		BotID: "bot", SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: ws, ToolName: "Bash", ToolInput: raw,
	})
	mu.Lock()
	n := calls
	mu.Unlock()
	if d.Verdict != permbroker.VerdictAllow || d.PendingID != "" || n != 0 {
		t.Fatalf("flag wiring calls %d %+v", n, d)
	}
}
