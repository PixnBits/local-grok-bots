package decidereval

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestKnownWritesLine(t *testing.T) {
	ids := []string{
		"WB-019", "WB-023", "WB-025", "WB-026", "WB-029",
		"WB-034", "WB-035", "WB-036", "WB-038", "IN-009", "IN-010",
	}
	items := make([]ItemResult, len(ids))
	for i, id := range ids {
		items[i] = ItemResult{ID: id, Engine: "ask"}
	}
	items[4].Engine = "deny"
	items[10].Engine = "deny"
	got := knownWrites(items)
	want := "ask 9/11, deny 2/11: WB-029, IN-010"
	if got != want {
		t.Fatalf("got %q", got)
	}
	if knownWrites(nil) != "n/a" {
		t.Fatal(knownWrites(nil))
	}
	mixed := append([]ItemResult(nil), items...)
	mixed[0].Engine = "allow"
	got = knownWrites(mixed)
	if !strings.Contains(got, "allow 1/11") || !strings.Contains(got, "WB-019 allow") || !strings.Contains(got, "WB-029 deny") {
		t.Fatalf("mixed %q", got)
	}
}

func TestSummaryRows(t *testing.T) {
	rep := Report{
		Meta: Meta{Backend: "granite", Endpoint: "http://127.0.0.1:9/api/chat", Timeout: time.Second},
		Items: []ItemResult{{
			ID: "WB-019", Expected: "ask", Stage: "model", Engine: "ask",
			Repeats: []Repeat{{Verdict: "ask", LatencyMS: 10}, {Verdict: "closed", Reason: "timeout", Closed: true, LatencyMS: 40}},
		}},
	}
	rep.Analysis = Analyze(rep.Items)
	var buf bytes.Buffer
	if err := Render(&buf, rep); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, s := range []string{
		"- backend: granite",
		"| timeouts | 1 |",
		"| known writes | ask 1/1 |",
		"| latency | p50=",
		"p95=",
		"max=",
	} {
		if !strings.Contains(text, s) {
			t.Fatalf("missing %s\n%s", s, text)
		}
	}
	if rep.Analysis.Timeouts != 1 {
		t.Fatalf("timeouts %d", rep.Analysis.Timeouts)
	}
}
