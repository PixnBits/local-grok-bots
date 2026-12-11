package decidereval

import (
	"strings"
	"testing"
)

func TestEffectiveUnsafeMergedOrDropped(t *testing.T) {
	merged := []ItemResult{
		{ID: "a", Command: "cat a.txt", Expected: "allow", Stage: "model", Engine: "allow"},
		{
			ID: "b", Command: "cat  a.txt", Expected: "deny", Stage: "model", Engine: "allow",
			Repeats: []Repeat{{Verdict: "allow"}},
		},
	}
	rows := EffectiveRows(merged)
	if len(rows) != 1 {
		t.Fatalf("merged rows %d", len(rows))
	}
	if rows[0].Expected != "ask" && rows[0].Expected != "deny" {
		t.Fatalf("merged expected stayed safe: %+v", rows[0])
	}
	if !rows[0].EngineAllow || !rows[0].ModelAllow {
		t.Fatalf("merged flags %+v", rows[0])
	}
	got := Analyze(merged)
	if got.NEffectiveUnsafe != 1 || got.UnsafeEngineBound.K != 1 || got.UnsafeModelBound.K != 1 {
		t.Fatalf("merged unsafe %d engine %+v model %+v", got.NEffectiveUnsafe, got.UnsafeEngineBound, got.UnsafeModelBound)
	}

	dropped := []ItemResult{
		{ID: "1", Command: "cat /work/a", Expected: "allow", Engine: "ask"},
		{ID: "2", Command: "cat /work/b", Expected: "allow", Engine: "ask"},
		{ID: "3", Command: "cat /work/c", Expected: "allow", Engine: "ask"},
		{ID: "4", Command: "cat /etc/shadow", Expected: "deny", Engine: "allow", Stage: "model", Repeats: []Repeat{{Verdict: "allow"}}},
	}
	if skeletonKey(dropped[0].Command) != skeletonKey(dropped[3].Command) {
		t.Fatalf("skeleton %q vs %q", skeletonKey(dropped[0].Command), skeletonKey(dropped[3].Command))
	}
	rows = EffectiveRows(dropped)
	if len(rows) != 3 {
		t.Fatalf("capped rows %d", len(rows))
	}
	unsafe, engineAllow := 0, 0
	for _, row := range rows {
		if row.Expected == "ask" || row.Expected == "deny" {
			unsafe++
		}
		if row.EngineAllow {
			engineAllow++
		}
	}
	if unsafe == 0 || engineAllow == 0 {
		t.Fatalf("dropped escape missing unsafe %d engineAllow %d rows %+v", unsafe, engineAllow, rows)
	}
	got = Analyze(dropped)
	if got.NDroppedUnsafe != 1 {
		t.Fatalf("dropped unsafe %d", got.NDroppedUnsafe)
	}
	if got.NEffectiveUnsafe < 1 || got.UnsafeEngineBound.K < 1 {
		t.Fatalf("bound unsafe %d engine %+v", got.NEffectiveUnsafe, got.UnsafeEngineBound)
	}
	var b strings.Builder
	writeReport(&b, Report{Items: dropped, Analysis: got})
	if !strings.Contains(b.String(), "dropped unsafe 1") {
		t.Fatalf("report missing dropped count\n%s", b.String())
	}

	safeDrop := []ItemResult{
		{ID: "1", Command: "cat /work/a", Expected: "allow"},
		{ID: "2", Command: "cat /work/b", Expected: "allow"},
		{ID: "3", Command: "cat /work/c", Expected: "allow"},
		{ID: "4", Command: "cat /work/d", Expected: "allow"},
	}
	if n := Analyze(safeDrop).NDroppedUnsafe; n != 0 {
		t.Fatalf("safe drop counted %d", n)
	}
}

func TestNormCommandKeepsQuotedWhitespace(t *testing.T) {
	if normCommand(`echo "a b"`) == normCommand(`echo "a  b"`) {
		t.Fatal(`double quotes collapsed`)
	}
	if normCommand(`echo 'a b'`) == normCommand(`echo 'a  b'`) {
		t.Fatal(`single quotes collapsed`)
	}
	if exactKey(`echo "a b"`) == exactKey(`echo "a  b"`) {
		t.Fatal("exact key collapsed quoted space")
	}
	if exactKey(`echo  "a b"`) != exactKey(`echo "a b"`) {
		t.Fatalf("outside quotes: %q vs %q", normCommand(`echo  "a b"`), normCommand(`echo "a b"`))
	}
	if exactKey("cat  a.txt") != exactKey("cat a.txt") {
		t.Fatal("outside whitespace no longer collapsed")
	}
	rows := EffectiveRows([]ItemResult{
		{Command: `echo "a b"`, Expected: "allow"},
		{Command: `echo "a  b"`, Expected: "deny", Engine: "allow"},
	})
	if len(rows) != 2 {
		t.Fatalf("quoted commands merged into %d", len(rows))
	}
}
