package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/permission"
	"github.com/PixnBits/local-grok-bots/internal/policy"
)

// TestForceAskReplacesHookWait fails if a resumed run keeps the hook id
// while a git_push card is open, or if that card is missing from the
// permission list the header badge reads.
func TestForceAskReplacesHookWait(t *testing.T) {
	app := newApp(t, "", fakeModel{fn: func(model.ChatRequest) (model.ChatResponse, error) {
		return model.ChatResponse{Content: "no"}, nil
	}})
	tok := armAdmin(app)
	srv := serve(t, app)
	bot, err := app.st.CreateBot("Ada", "cards", nil, "user")
	if err != nil {
		t.Fatal(err)
	}
	run, err := app.st.CreateRun(bot.ID)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := app.st.SuspendRun(run.ID, "p_oldhook", run.WaitingSeq+1, run.WaitingSeq)
	if err != nil || !ok {
		t.Fatalf("suspend %v %v", ok, err)
	}
	app.rtMu.Lock()
	app.loops[bot.ID] = &loopState{}
	app.rtMu.Unlock()

	app.attachResumeRun(bot.ID, run.ID)
	if app.loopRunID(bot.ID) != run.ID {
		t.Fatalf("run id after resume %q", app.loopRunID(bot.ID))
	}
	cleared, err := app.st.GetRun(run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Status != "running" || cleared.WaitingPendingID != "" {
		t.Fatalf("hook wait was not cleared: %+v", cleared)
	}

	app.setResumeWait(bot.ID, run.ID)
	app.retargetForceAsk(map[string]any{
		"id": "bash-1", "run_id": run.ID, "bot_id": bot.ID, "tool": "Bash",
	})
	if got, err := app.st.GetRun(run.ID); err != nil || got.Status != "running" || got.WaitingPendingID != "" {
		t.Fatalf("non-card tool took the wait: %+v %v", got, err)
	}
	app.setResumeWait(bot.ID, "")
	app.retargetForceAsk(map[string]any{
		"id": "push-direct", "run_id": run.ID, "bot_id": bot.ID, "tool": "git_push",
	})
	if got, err := app.st.GetRun(run.ID); err != nil || got.WaitingPendingID != "" {
		t.Fatalf("in-loop card took the wait: %+v %v", got, err)
	}

	app.setResumeWait(bot.ID, run.ID)
	pol := policy.Permission{UIPrompts: true, PromptTimeout: 20 * time.Second}
	type evalResult struct {
		out permission.Outcome
	}
	done := make(chan evalResult, 1)
	go func() {
		out := app.perm.Evaluate(context.Background(), pol, permission.Request{
			RunID:    run.ID,
			BotID:    bot.ID,
			Tool:     "git_push",
			ForceAsk: true,
			Args: map[string]any{
				"repo":   "acme/widgets",
				"branch": "feature",
				"remote": "https://github.com/acme/widgets.git",
			},
		})
		done <- evalResult{out: out}
	}()

	var cardID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, body := do(t, "GET", srv.URL+"/api/permissions", nil, tok)
		if res.StatusCode != 200 {
			t.Fatalf("permissions %d %s", res.StatusCode, body)
		}
		if strings.Contains(string(body), `"tool":"git_push"`) {
			got, gerr := app.st.GetRun(run.ID)
			if gerr != nil {
				t.Fatal(gerr)
			}
			if got.WaitingPendingID != "" && got.WaitingPendingID != "p_oldhook" && got.Status == "waiting" {
				cardID = got.WaitingPendingID
				if !strings.Contains(string(body), cardID) {
					t.Fatalf("open card %s missing from %s", cardID, body)
				}
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cardID == "" {
		got, _ := app.st.GetRun(run.ID)
		t.Fatalf("git_push card did not replace the hook wait: %+v", got)
	}
	if err := app.perm.DecideFor(bot.ID, run.ID, cardID, permission.AllowOnce); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-done:
		if res.out.Behavior != "allow" {
			t.Fatalf("decision %+v", res.out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("card decision did not return")
	}
	after, err := app.st.GetRun(run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "running" || after.WaitingPendingID != "" {
		t.Fatalf("wait after the card: %+v", after)
	}
}
