package permbroker

import (
	"context"
	"strings"
	"testing"
)

func TestApproveAllSkipsCriticalAndGitReason(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	normal := e.Evaluate(ctx, bashReq("bot", "s", "t", "/work", "echo hi"))
	if normal.PendingID == "" || normal.Level == LevelCritical {
		t.Fatalf("normal %+v", normal)
	}
	critReq := bashReq("bot", "s", "t", "/work", "gh auth token")
	critReq.Origin = OriginNative
	crit := e.Evaluate(ctx, critReq)
	if crit.Level != LevelCritical || crit.PendingID == "" {
		t.Fatalf("critical %+v", crit)
	}
	git := e.Evaluate(ctx, bashReq("bot", "s", "t", "/work", "echo there"))
	if git.PendingID == "" || git.PendingID == normal.PendingID {
		t.Fatalf("git %+v", git)
	}
	e.mu.Lock()
	e.byID[git.PendingID].GitReason = "config changed"
	e.mu.Unlock()

	rep, err := e.ApproveAll([]string{normal.PendingID, crit.PendingID, git.PendingID, "missing"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OKCount != 1 || rep.Approved != 1 || rep.Skipped != 3 || len(rep.Results) != 4 {
		t.Fatalf("%+v", rep)
	}
	if !rep.Results[0].OK || rep.Results[0].ID != normal.PendingID {
		t.Fatalf("normal %+v", rep.Results[0])
	}
	if rep.Results[1].OK || rep.Results[1].Error != ErrScope.Error() || rep.Results[1].ID != crit.PendingID {
		t.Fatalf("critical %+v", rep.Results[1])
	}
	if rep.Results[2].OK || rep.Results[2].Error != ErrScope.Error() || rep.Results[2].ID != git.PendingID {
		t.Fatalf("git %+v", rep.Results[2])
	}
	if rep.Results[3].OK || rep.Results[3].Error != ErrNotFound.Error() {
		t.Fatalf("missing %+v", rep.Results[3])
	}
	if _, ok := e.binds[crit.PendingID]; ok {
		t.Fatal("approve-all bound a critical item")
	}
	e.ReleasePending(crit.PendingID)
	e.ReleasePending(git.PendingID)
	left := map[string]Pending{}
	for _, item := range e.ListPending() {
		left[item.ID] = item
	}
	if _, ok := left[normal.PendingID]; ok {
		t.Fatal("normal item still pending")
	}
	if left[crit.PendingID].Level != LevelCritical || strings.TrimSpace(left[git.PendingID].GitReason) == "" {
		t.Fatalf("skipped items %+v", left)
	}
	if err := e.Decide(crit.PendingID, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.binds[crit.PendingID]; !ok {
		t.Fatal("individual approve did not bind")
	}
}

func TestNormalisedDuplicateAsksCollapse(t *testing.T) {
	e := testEngine(t)
	ctx := context.Background()
	first := e.Evaluate(ctx, bashReq("bot", "s", "t", "/work", "echo hi"))
	second := e.Evaluate(ctx, bashReq("bot", "s", "t", "/work", "echo  hi"))
	if first.PendingID == "" || second.PendingID != first.PendingID {
		t.Fatalf("first %+v second %+v", first, second)
	}
	if !strings.Contains(first.Reason, "do not retry the identical command until told approved") {
		t.Fatalf("reason %q", first.Reason)
	}
	if pending := e.ListPending(); len(pending) != 1 {
		t.Fatalf("pending %d", len(pending))
	}
	other := e.Evaluate(ctx, bashReq("bot", "s", "t", "/work/sub", "echo hi"))
	if other.PendingID == "" || other.PendingID == first.PendingID {
		t.Fatalf("other cwd collapsed first %+v other %+v", first, other)
	}
	if pending := e.ListPending(); len(pending) != 2 {
		t.Fatalf("two directories pending %d", len(pending))
	}
}

func TestGroupPendingByBotAndRun(t *testing.T) {
	items := []Pending{
		{ID: "a", BotID: "bot", RunID: "run"},
		{ID: "b", BotID: "bot", RunID: "run"},
		{ID: "c", BotID: "other", RunID: "run"},
		{ID: "d", BotID: "bot", RunID: ""},
		{ID: "e", BotID: "bot", RunID: ""},
	}
	out, batches := GroupPending(items)
	if len(batches) != 4 {
		t.Fatalf("batches %+v", batches)
	}
	if batches[0].BatchID != "bot/run" || len(batches[0].IDs) != 2 || batches[0].IDs[0] != "a" || batches[0].IDs[1] != "b" {
		t.Fatalf("same run %+v", batches[0])
	}
	if batches[1].BatchID != "other/run" || len(batches[1].IDs) != 1 {
		t.Fatalf("other bot %+v", batches[1])
	}
	if batches[2].BatchID != "bot/item/d" || batches[3].BatchID != "bot/item/e" {
		t.Fatalf("empty run merged %+v", batches)
	}
	if out[0].BatchID != batches[0].BatchID || out[3].BatchID != "bot/item/d" {
		t.Fatalf("item ids %+v", out)
	}
}
