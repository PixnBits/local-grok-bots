package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/policy"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

const (
	qAsk1   = "echo QUEUED_ASK_1"
	qAllow1 = "git status"
	qAsk2   = "echo QUEUED_ASK_2"
	qAllow2 = "git diff"
	qAsk3   = "echo QUEUED_ASK_3"
)

func queuedScriptServer(t *testing.T, calls *atomic.Int32, bodies *[]string, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	commands := []string{qAsk1, qAllow1, qAsk2, qAllow2, qAsk3}
	callsJSON := make([]map[string]any, len(commands))
	for i, cmd := range commands {
		callsJSON[i] = map[string]any{
			"function": map[string]any{"name": "run_shell", "arguments": map[string]string{"command": cmd}},
		}
	}
	rawCalls, err := json.Marshal(callsJSON)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		mu.Lock()
		*bodies = append(*bodies, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-ndjson")
		if calls.Add(1) == 1 {
			_, _ = fmt.Fprintf(w, "{\"message\":{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":%s},\"done\":true}\n", rawCalls)
			return
		}
		_, _ = fmt.Fprintf(w, "{\"message\":{\"role\":\"assistant\",\"content\":%q},\"done\":true}\n", "standing by")
	}))
	t.Cleanup(srv.Close)
	return srv
}

type qCard struct {
	ID        string `json:"id"`
	RunID     string `json:"run_id"`
	BotID     string `json:"bot_id"`
	Command   string `json:"command"`
	BatchID   string `json:"batch_id"`
	Level     string `json:"level"`
	GitReason string `json:"git_reason"`
}

type qBatch struct {
	BatchID string   `json:"batch_id"`
	BotID   string   `json:"bot_id"`
	RunID   string   `json:"run_id"`
	IDs     []string `json:"ids"`
}

func (r *resumeRig) pendingDoc() (cards []qCard, batches []qBatch) {
	r.t.Helper()
	res, b := do(r.t, "GET", r.srv.URL+"/api/permbroker/pending", nil, r.token)
	if res.StatusCode != 200 {
		r.t.Fatalf("pending %d %s", res.StatusCode, b)
	}
	var doc struct {
		Pending []qCard  `json:"pending"`
		Batches []qBatch `json:"batches"`
	}
	decodeJSON(r.t, b, &doc)
	return doc.Pending, doc.Batches
}

func shellOKCommands(t *testing.T, app *App, botID string) []string {
	t.Helper()
	ev, err := app.st.ListLog(botID, "", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	var start string
	var have bool
	for i := len(ev) - 1; i >= 0; i-- {
		var d struct {
			Name      string         `json:"name"`
			OK        bool           `json:"ok"`
			Arguments map[string]any `json:"arguments"`
		}
		if json.Unmarshal(ev[i].Detail, &d) != nil || d.Name != "run_shell" {
			continue
		}
		switch ev[i].Kind {
		case "tool_start":
			cmd, _ := d.Arguments["command"].(string)
			start = cmd
			have = true
		case "tool_end":
			if d.OK && have {
				out = append(out, start)
			}
			have = false
		}
	}
	return out
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestQueuedAskThreeAsksTwoAllows(t *testing.T) {
	skipIfHostRootLooksLikeNobody(t)
	for _, mode := range []string{"block", "queue"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			var bodies []string
			var mu sync.Mutex
			modelSrv := queuedScriptServer(t, &calls, &bodies, &mu)
			app := newApp(t, "", model.NewOllama(modelSrv.URL))
			app.editPol(func(p *policy.Policy) {
				p.Broker = "hook"
				p.AskMode = mode
			})
			app.cfg.AuthToken = resumeAdminToken
			srv := serve(t, app)
			res, b := do(t, "POST", srv.URL+"/api/bots", map[string]string{"name": "Queue", "instructions": "shell"}, resumeAdminToken)
			if res.StatusCode != 201 && res.StatusCode != 200 {
				t.Fatalf("create %d %s", res.StatusCode, b)
			}
			var bot store.Bot
			decodeJSON(t, b, &bot)
			for _, cmd := range []string{qAllow1, qAllow2} {
				res, b = do(t, "POST", srv.URL+"/api/permbroker/rules", map[string]any{
					"kind": "exact", "argv": strings.Split(cmd, " "), "scope": "bot", "bot_id": bot.ID, "effect": "allow",
				}, resumeAdminToken)
				if res.StatusCode != 200 {
					t.Fatalf("rule %s %d %s", cmd, res.StatusCode, b)
				}
			}
			rig := &resumeRig{t: t, app: app, srv: srv, token: resumeAdminToken, bot: bot, calls: &calls, bodies: &bodies, mu: &mu}
			ws, err := app.shellWorkspace(bot.ID)
			if err != nil {
				t.Fatalf("workspace: %v", err)
			}
			init := exec.Command("git", "init")
			init.Dir = ws
			if out, err := init.CombinedOutput(); err != nil {
				t.Fatalf("git init: %v %s", err, out)
			}
			rig.post("go")
			if mode == "block" {
				assertBlockAsk(t, rig)
				return
			}
			assertQueueAsk(t, rig)
		})
	}
}

func assertBlockAsk(t *testing.T, rig *resumeRig) {
	t.Helper()
	var card qCard
	waitUntil(t, "block wait", func() bool {
		cards, _ := rig.pendingDoc()
		if len(cards) != 1 {
			return false
		}
		run, err := rig.app.st.GetRun(cards[0].RunID)
		card = cards[0]
		return err == nil && run.Status == "waiting" && rig.modelCalls() == 1
	})
	if strings.Contains(card.Command, "QUEUED_ALLOW") || !strings.Contains(card.Command, "QUEUED_ASK_1") {
		t.Fatalf("block stopped on %q", card.Command)
	}
	if cmds := shellOKCommands(t, rig.app, rig.bot.ID); len(cmds) != 0 {
		t.Fatalf("block executed %v", cmds)
	}
	if strings.Contains(rig.joinedBodies(), "NOT RUN") || strings.Contains(rig.joinedBodies(), "pending approval") {
		t.Fatal("block mode showed the ask to the model")
	}
	ck, kind := rig.app.readCheckpoint(card.ID)
	if kind != "" || ck.State != ckOpen || ck.Queued {
		t.Fatalf("block checkpoint %s queued=%v state=%s", kind, ck.Queued, ck.State)
	}
	res, b := rig.decide(card.ID, "approve", "once")
	if res.StatusCode != 200 {
		t.Fatalf("approve %d %s", res.StatusCode, b)
	}
	waitUntil(t, "block done", func() bool {
		run, err := rig.app.st.GetRun(card.RunID)
		cmds := shellOKCommands(t, rig.app, rig.bot.ID)
		return err == nil && run.Status == "done" && reflect.DeepEqual(cmds, []string{qAsk1})
	})
	if strings.Contains(rig.joinedBodies(), "NOT RUN") || strings.Contains(rig.joinedBodies(), "pending approval") {
		t.Fatal("block continuation showed the ask sentence")
	}
	res, b = rig.decide(card.ID, "approve", "once")
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("second approve %d %s", res.StatusCode, b)
	}
	if cmds := shellOKCommands(t, rig.app, rig.bot.ID); !reflect.DeepEqual(cmds, []string{qAsk1}) {
		t.Fatalf("executed twice %v", cmds)
	}
}

func assertQueueAsk(t *testing.T, rig *resumeRig) {
	t.Helper()
	var cards []qCard
	waitUntil(t, "queue wait", func() bool {
		var batches []qBatch
		cards, batches = rig.pendingDoc()
		if len(cards) != 3 || len(batches) != 1 || rig.modelCalls() < 2 {
			return false
		}
		run, err := rig.app.st.GetRun(cards[0].RunID)
		cmds := shellOKCommands(t, rig.app, rig.bot.ID)
		return err == nil && run.Status == "waiting" && reflect.DeepEqual(cmds, []string{qAllow1, qAllow2}) &&
			batches[0].BotID == rig.bot.ID && batches[0].RunID == cards[0].RunID && len(batches[0].IDs) == 3 &&
			cards[0].BatchID == batches[0].BatchID && cards[1].BatchID == batches[0].BatchID
	})
	if !strings.Contains(rig.joinedBodies(), "NOT RUN:") {
		t.Fatal("model did not see the not-run result")
	}
	if strings.Contains(rig.joinedBodies(), "pending approval") {
		t.Fatal("queue mode sent the hook denial sentence to the model")
	}
	byCmd := map[string]qCard{}
	for _, c := range cards {
		byCmd[c.Command] = c
		ck, kind := rig.app.readCheckpoint(c.ID)
		if kind != "" || ck.State != ckOpen || !ck.Queued {
			t.Fatalf("checkpoint %s %s queued=%v", c.Command, kind, ck.Queued)
		}
	}
	ask1, ok1 := byCmd[qAsk1]
	ask2, ok2 := byCmd[qAsk2]
	ask3, ok3 := byCmd[qAsk3]
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("cards %+v", cards)
	}
	runID := ask1.RunID
	approve := func(id string, want []string, pending int) {
		t.Helper()
		res, b := rig.decide(id, "approve", "once")
		if res.StatusCode != 200 {
			t.Fatalf("approve %s %d %s", id, res.StatusCode, b)
		}
		waitUntil(t, "approved "+id, func() bool {
			run, err := rig.app.st.GetRun(runID)
			cmds := shellOKCommands(t, rig.app, rig.bot.ID)
			left, _ := rig.pendingDoc()
			return err == nil && run.Status == "waiting" && reflect.DeepEqual(cmds, want) && len(left) == pending
		})
	}
	approve(ask1.ID, []string{qAllow1, qAllow2, qAsk1}, 2)
	approve(ask3.ID, []string{qAllow1, qAllow2, qAsk1, qAsk3}, 1)
	res, b := rig.decide(ask2.ID, "deny", "")
	if res.StatusCode != 200 {
		t.Fatalf("deny %d %s", res.StatusCode, b)
	}
	want := []string{qAllow1, qAllow2, qAsk1, qAsk3}
	waitUntil(t, "queue done", func() bool {
		run, err := rig.app.st.GetRun(runID)
		cmds := shellOKCommands(t, rig.app, rig.bot.ID)
		return err == nil && run.Status == "done" && reflect.DeepEqual(cmds, want)
	})
	body := rig.joinedBodies()
	if !strings.Contains(body, "tool result for earlier call "+ask1.ID) || !strings.Contains(body, "tool result for earlier call "+ask3.ID) {
		t.Fatal("approved results were not delivered")
	}
	if !strings.Contains(body, "tool result for earlier call "+ask2.ID) || !strings.Contains(body, "denied by user") {
		t.Fatal("denial was not delivered")
	}
	for _, id := range []string{ask1.ID, ask2.ID, ask3.ID} {
		ck, kind := rig.app.readCheckpoint(id)
		if kind != "" || ck.State != ckConsumed {
			t.Fatalf("checkpoint %s state %s kind %s", id, ck.State, kind)
		}
		res, b = rig.decide(id, "approve", "once")
		if res.StatusCode != http.StatusConflict {
			t.Fatalf("second decide %s %d %s", id, res.StatusCode, b)
		}
	}
	cmds := shellOKCommands(t, rig.app, rig.bot.ID)
	if !reflect.DeepEqual(cmds, want) {
		t.Fatalf("executed again %v", cmds)
	}
	for _, cmd := range want {
		n := 0
		for _, got := range cmds {
			if got == cmd {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%s ran %d times", cmd, n)
		}
	}
}

func TestQueuedAskDeletedOrEndedIsConflict(t *testing.T) {
	skipIfHostRootLooksLikeNobody(t)
	t.Run("deleted bot", func(t *testing.T) {
		rig, _ := newResumeRig(t, "", "echo DELETE_QUEUE", "nope", nil)
		rig.post("go")
		card := rig.waitCard()
		res, b := do(t, http.MethodDelete, rig.srv.URL+"/api/bots/"+rig.bot.ID, nil, rig.token)
		if res.StatusCode != http.StatusNoContent {
			t.Fatalf("delete %d %s", res.StatusCode, b)
		}
		res, b = rig.decide(card.ID, "approve", "once")
		if res.StatusCode != http.StatusConflict {
			t.Fatalf("decide %d %s", res.StatusCode, b)
		}
		if shellOKCount(t, rig.app, rig.bot.ID) != 0 {
			t.Fatal("deleted bot ran the command")
		}
	})
	t.Run("ended session", func(t *testing.T) {
		rig, _ := newResumeRig(t, "", "echo END_QUEUE", "nope", nil)
		rig.post("go")
		card := rig.waitCard()
		rig.app.broker.CancelSession(rig.bot.ID, "shell:"+rig.bot.ID)
		res, b := rig.decide(card.ID, "approve", "once")
		if res.StatusCode != http.StatusConflict {
			t.Fatalf("decide %d %s", res.StatusCode, b)
		}
		if shellOKCount(t, rig.app, rig.bot.ID) != 0 {
			t.Fatal("ended session ran the command")
		}
	})
}
