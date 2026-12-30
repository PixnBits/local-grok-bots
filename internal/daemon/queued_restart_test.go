package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/permbroker"
	"github.com/PixnBits/local-grok-bots/internal/policy"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

// TestQueuedSiblingAsksSurviveRestart fails if a restart drops a queued
// sibling card or runs one of those commands before a person decides.
func TestQueuedSiblingAsksSurviveRestart(t *testing.T) {
	skipIfHostRootLooksLikeNobody(t)
	var calls atomic.Int32
	var bodies []string
	var mu sync.Mutex
	modelSrv := queuedScriptServer(t, &calls, &bodies, &mu)
	dir := t.TempDir()
	app := newApp(t, dir, model.NewOllama(modelSrv.URL))
	app.editPol(func(p *policy.Policy) {
		p.Broker = "hook"
		p.AskMode = "queue"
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
	ws, err := app.shellWorkspace(bot.ID)
	if err != nil {
		t.Fatal(err)
	}
	init := exec.Command("git", "init")
	init.Dir = ws
	if out, err := init.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	rig := &resumeRig{t: t, app: app, srv: srv, token: resumeAdminToken, bot: bot, calls: &calls, bodies: &bodies, mu: &mu, dir: dir}
	rig.post("go")
	var cards []qCard
	waitUntil(t, "queued siblings", func() bool {
		var batches []qBatch
		cards, batches = rig.pendingDoc()
		if len(cards) != 3 || len(batches) != 1 {
			return false
		}
		run, err := app.st.GetRun(cards[0].RunID)
		cmds := shellOKCommands(t, app, bot.ID)
		return err == nil && (run.Status == "waiting" || run.Status == "running") &&
			reflect.DeepEqual(cmds, []string{qAllow1, qAllow2})
	})
	ids := map[string]string{}
	for _, c := range cards {
		ids[c.Command] = c.ID
		ck, kind := app.readCheckpoint(c.ID)
		if kind != "" || !ck.Queued || ck.State != ckOpen {
			t.Fatalf("checkpoint %s %s queued=%v", c.Command, kind, ck.Queued)
		}
	}
	if ids[qAsk1] == "" || ids[qAsk2] == "" || ids[qAsk3] == "" {
		t.Fatalf("cards %+v", cards)
	}
	callsBefore := calls.Load()
	app.Shutdown()
	app2 := newApp(t, dir, model.NewOllama(modelSrv.URL))
	app2.cfg.AuthToken = resumeAdminToken
	srv2 := serve(t, app2)
	res, b = do(t, "GET", srv2.URL+"/api/permbroker/pending", nil, resumeAdminToken)
	if res.StatusCode != 200 {
		t.Fatalf("pending %d %s", res.StatusCode, b)
	}
	var doc struct {
		Pending []qCard `json:"pending"`
	}
	decodeJSON(t, b, &doc)
	if len(doc.Pending) != 3 {
		t.Fatalf("restored %+v", doc.Pending)
	}
	gotIDs := map[string]bool{}
	for _, c := range doc.Pending {
		gotIDs[c.ID] = true
	}
	for _, id := range ids {
		if !gotIDs[id] {
			t.Fatalf("missing %s in %+v", id, doc.Pending)
		}
	}
	if cmds := shellOKCommands(t, app2, bot.ID); !reflect.DeepEqual(cmds, []string{qAllow1, qAllow2}) {
		t.Fatalf("restart executed %v", cmds)
	}
	if calls.Load() != callsBefore {
		t.Fatalf("restart called the model %d -> %d", callsBefore, calls.Load())
	}
	res, b = do(t, "POST", srv2.URL+"/api/permbroker/pending/"+ids[qAsk1], map[string]string{"decision": "approve", "scope": "once"}, resumeAdminToken)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("approve %d %s", res.StatusCode, b)
	}
	waitUntil(t, "approved after restart", func() bool {
		cmds := shellOKCommands(t, app2, bot.ID)
		for _, c := range cmds {
			if c == qAsk1 {
				return true
			}
		}
		return false
	})
	n := 0
	for _, c := range shellOKCommands(t, app2, bot.ID) {
		if c == qAsk1 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("ask ran %d times in %v", n, shellOKCommands(t, app2, bot.ID))
	}
}

// TestQueuedSiblingRestoreWithoutSandbox covers shouldRestore for queued
// siblings without a uid-0 /usr/bin or a jail. A dropped-sibling mutant
// of queuedPeerWaiting fails this.
func TestQueuedSiblingRestoreWithoutSandbox(t *testing.T) {
	app := newApp(t, "", fakeModel{fn: func(model.ChatRequest) (model.ChatResponse, error) {
		return model.ChatResponse{Content: "idle"}, nil
	}})
	app.editPol(func(p *policy.Policy) { p.Broker = "hook" })
	bot, err := app.st.CreateBot("Queue", "help", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	run, err := app.st.InsertRunningRun(bot.ID)
	if err != nil {
		t.Fatal(err)
	}
	ws := app.botWorkspace(bot.ID)
	app.broker.SetBotContext(bot.ID, ws, nil)
	ctx := context.Background()
	ids := make([]string, 2)
	for i, cmd := range []string{"echo QUEUED_SIB_A", "echo QUEUED_SIB_B"} {
		raw, err := json.Marshal(map[string]string{"command": cmd})
		if err != nil {
			t.Fatal(err)
		}
		d := app.broker.Evaluate(ctx, permbroker.Request{
			BotID: bot.ID, SessionID: "shell:" + bot.ID, RunID: run.ID, TaskID: "task",
			Cwd: ws, Workspace: ws, ToolName: "run_shell", ToolInput: raw,
			Origin: permbroker.OriginNative,
		})
		if d.PendingID == "" {
			t.Fatalf("%s %+v", cmd, d)
		}
		ids[i] = d.PendingID
		snap, ok := app.broker.SnapshotPending(d.PendingID)
		if !ok {
			t.Fatalf("snapshot %s", d.PendingID)
		}
		ck := checkpoint{
			V: 1, BotID: bot.ID, RunID: run.ID, TaskID: "task", SessionID: "shell:" + bot.ID,
			PendingID: d.PendingID, ToolName: "run_shell",
			ToolArgs: map[string]any{"command": cmd}, Cwd: ws, State: ckOpen, Queued: true,
			Messages: []model.Message{{Role: "user", Content: "go"}},
			Origin:   permbroker.OriginNative, Pending: snap,
		}
		if err := app.writeCheckpoint(ck); err != nil {
			t.Fatal(err)
		}
		app.broker.ReleasePending(d.PendingID)
	}
	okRun, err := app.st.SuspendRun(run.ID, ids[0], 1, 0)
	if err != nil || !okRun {
		t.Fatalf("suspend %v %v", okRun, err)
	}
	for i, id := range ids {
		ck, kind := app.readCheckpoint(id)
		if kind != "" {
			t.Fatalf("read %s %s", id, kind)
		}
		ok, why := app.shouldRestore(ck)
		if !ok {
			t.Fatalf("sibling %d restore %v %s", i, ok, why)
		}
	}
	app.loadApprovalCheckpoints()
	got := map[string]bool{}
	for _, p := range app.broker.ListPending() {
		got[p.ID] = true
	}
	for i, id := range ids {
		if !got[id] {
			t.Fatalf("missing sibling %d %s in %+v", i, id, app.broker.ListPending())
		}
		ck, kind := app.readCheckpoint(id)
		if kind != "" || ck.State != ckOpen || !ck.Queued {
			t.Fatalf("after load %s %s %+v", id, kind, ck)
		}
	}
	st, err := app.st.GetRun(run.ID)
	if err != nil || st.Status != "waiting" {
		t.Fatalf("run after restore %+v %v", st, err)
	}
}
