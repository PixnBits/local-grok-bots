package permbroker

import (
	"context"
	"testing"
)

// TestNativeOnceRetryLeavesTokenForResume fails if a plain Evaluate
// between Decide and ResumeEval consumes a run-scoped native once-token.
// A direct call with no run id still takes its token on the next Evaluate.
func TestNativeOnceRetryLeavesTokenForResume(t *testing.T) {
	t.Run("decide", func(t *testing.T) {
		assertNativeOnceReserved(t, false)
	})
	t.Run("approve-all", func(t *testing.T) {
		assertNativeOnceReserved(t, true)
	})
	t.Run("hook-retry-still-takes", func(t *testing.T) {
		e := testEngine(t)
		ctx := context.Background()
		req := bashReq("bot", "sess", "task", "/work", "echo hi")
		req.Origin = OriginHook
		first := e.Evaluate(ctx, req)
		if first.PendingID == "" {
			t.Fatalf("%+v", first)
		}
		if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
			t.Fatal(err)
		}
		if d := e.Evaluate(ctx, req); d.Verdict != VerdictAllow || d.Actor != "human" {
			t.Fatalf("hook retry %+v", d)
		}
	})
	t.Run("empty-origin-retry-still-takes", func(t *testing.T) {
		e := testEngine(t)
		ctx := context.Background()
		req := bashReq("bot", "sess", "task", "/work", "echo hi")
		first := e.Evaluate(ctx, req)
		if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
			t.Fatal(err)
		}
		if d := e.Evaluate(ctx, req); d.Verdict != VerdictAllow || d.Actor != "human" {
			t.Fatalf("empty origin %+v", d)
		}
	})
	t.Run("empty-run-retry-still-takes", func(t *testing.T) {
		e := testEngine(t)
		ctx := context.Background()
		req := bashReq("bot", "sess", "task", "/work", "echo hi")
		req.Origin = OriginNative
		req.RunID = ""
		first := e.Evaluate(ctx, req)
		if first.PendingID == "" {
			t.Fatalf("%+v", first)
		}
		if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
			t.Fatal(err)
		}
		if d := e.Evaluate(ctx, req); d.Verdict != VerdictAllow || d.Actor != "human" {
			t.Fatalf("empty run %+v", d)
		}
	})
}

func assertNativeOnceReserved(t *testing.T, approveAll bool) {
	t.Helper()
	e := testEngine(t)
	ctx := context.Background()
	req := bashReq("bot", "sess", "task", "/work", "echo hi")
	req.Origin = OriginNative
	first := e.Evaluate(ctx, req)
	if first.Verdict == VerdictAllow || first.PendingID == "" {
		t.Fatalf("%+v", first)
	}
	if approveAll {
		rep, err := e.ApproveAll([]string{first.PendingID})
		if err != nil || rep.Approved != 1 {
			t.Fatalf("approve-all %v %+v", err, rep)
		}
	} else if err := e.Decide(first.PendingID, "approve", ScopeOnce); err != nil {
		t.Fatal(err)
	}
	retry := e.Evaluate(ctx, req)
	if retry.Verdict == VerdictAllow {
		t.Fatalf("retry took the token %+v", retry)
	}
	foreign := e.ResumeEval(ctx, req, "p_foreign")
	if foreign.Verdict == VerdictAllow {
		t.Fatalf("foreign pending id %+v", foreign)
	}
	resumed := e.ResumeEval(ctx, req, first.PendingID)
	if resumed.Verdict != VerdictAllow || resumed.Actor != "human" {
		t.Fatalf("resume %+v", resumed)
	}
	again := e.ResumeEval(ctx, req, first.PendingID)
	if again.Verdict == VerdictAllow {
		t.Fatalf("second resume %+v", again)
	}
}
