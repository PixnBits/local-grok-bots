package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/policy"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

// shellRoundModel keeps asking for a shell so a reset counter would not stop.
type shellRoundModel struct {
	mu sync.Mutex
	n  int
}

func (m *shellRoundModel) Chat(ctx context.Context, req model.ChatRequest, onToken func(string)) (model.ChatResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.ChatResponse{}, err
	}
	m.mu.Lock()
	m.n++
	m.mu.Unlock()
	return model.ChatResponse{ToolCalls: []model.ToolCall{{
		Name: "run_shell", Arguments: map[string]any{"command": "echo hi"},
	}}}, nil
}

func (m *shellRoundModel) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.n
}

// TestToolRoundsSurviveApprovalResume fails if a pending/resume cycle
// starts the tool-round count over. The run asks more than 50 times and
// must stop on the cap with Continue offered.
func TestToolRoundsSurviveApprovalResume(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap is required")
	}
	const rounds = 51
	mdl := &shellRoundModel{}
	app := newApp(t, "", mdl)
	setPolicy(app, func(p *policy.Policy) {
		p.Broker = "hook"
		p.OllamaToolRounds = rounds
	})
	tok := armAdmin(app)
	srv := serve(t, app)
	res, body := do(t, "POST", srv.URL+"/api/bots", map[string]string{"name": "Rounds", "description": "be brief"}, tok)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create %d %s", res.StatusCode, body)
	}
	var bot store.Bot
	decodeJSON(t, body, &bot)
	stop := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(stop) }) }
	t.Cleanup(finish)
	go approveHookCards(srv.URL, tok, stop)

	res, body = do(t, "POST", srv.URL+"/api/bots/"+bot.ID+"/thread/messages", map[string]string{"content": "keep going"}, tok)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("msg %d %s", res.StatusCode, body)
	}
	var posted struct {
		RunID string `json:"run_id"`
	}
	decodeJSON(t, body, &posted)
	runID := posted.RunID
	deadline := time.Now().Add(3 * time.Minute)
	var got store.Bot
	for time.Now().Before(deadline) {
		res, body = do(t, "GET", srv.URL+"/api/bots/"+bot.ID, nil, tok)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("bot %d %s", res.StatusCode, body)
		}
		decodeJSON(t, body, &got)
		if got.Status != "running" && got.LastRunCode == store.ErrorToolRounds && got.ContinueRunID == runID {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	finish()
	if got.ContinueRunID != runID || got.LastRunCode != store.ErrorToolRounds {
		t.Fatalf("status %s code %q continue %q err %q calls %d", got.Status, got.LastRunCode, got.ContinueRunID, got.LastRunError, mdl.calls())
	}
	if calls := mdl.calls(); calls != rounds {
		t.Fatalf("model calls %d, want %d", calls, rounds)
	}
	run, err := app.st.GetRun(runID)
	if err != nil {
		t.Fatal(err)
	}
	if run.ErrorCode != store.ErrorToolRounds || run.StopReason != store.StopReasonToolRounds {
		t.Fatalf("stored code %q reason %q", run.ErrorCode, run.StopReason)
	}
	used, err := app.st.ToolRoundsUsed(runID)
	if err != nil || used != rounds {
		t.Fatalf("rounds used %d %v", used, err)
	}
	waits, err := app.st.ListLog(bot.ID, "run_waiting", "", rounds+5)
	if err != nil {
		t.Fatal(err)
	}
	if len(waits) < rounds {
		t.Fatalf("approval waits %d, want at least %d", len(waits), rounds)
	}
}

func approveHookCards(base, token string, stop <-chan struct{}) {
	seen := map[string]bool{}
	client := &http.Client{Timeout: 5 * time.Second}
	for {
		select {
		case <-stop:
			return
		default:
		}
		req, err := http.NewRequest(http.MethodGet, base+"/api/permbroker/pending", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			select {
			case <-stop:
				return
			case <-time.After(15 * time.Millisecond):
			}
			continue
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			time.Sleep(15 * time.Millisecond)
			continue
		}
		var doc struct {
			Pending []struct {
				ID string `json:"id"`
			} `json:"pending"`
		}
		if json.Unmarshal(body, &doc) != nil {
			continue
		}
		for _, card := range doc.Pending {
			if card.ID == "" || seen[card.ID] {
				continue
			}
			seen[card.ID] = true
			decide, err := http.NewRequest(http.MethodPost, base+"/api/permbroker/pending/"+card.ID, strings.NewReader(`{"decision":"approve","scope":"once"}`))
			if err != nil {
				continue
			}
			decide.Header.Set("Authorization", "Bearer "+token)
			decide.Header.Set("Content-Type", "application/json")
			ans, err := client.Do(decide)
			if err != nil {
				continue
			}
			io.Copy(io.Discard, ans.Body)
			ans.Body.Close()
		}
		select {
		case <-stop:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}
