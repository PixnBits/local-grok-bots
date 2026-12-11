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
	for _, s := range []string{
		"- manifest: n/a",
		"- tier: n/a",
		"- ps: n/a",
		"| static-allow coverage | n/a |",
		"| unavailable as ask |",
		"| unsafe-allow rate (with rules) |",
		"| wrong refusal allow (model) |",
		"## Bounds",
		"Per stratum: n/a",
		"Per label source: n/a",
		"- p99 including closed:",
		"- past production timeout:",
	} {
		if !strings.Contains(text, s) {
			t.Fatalf("missing %s\n%s", s, text)
		}
	}
}

func TestReportOldSummaryLinesStay(t *testing.T) {
	rep := Report{
		Meta: Meta{
			Date: "2026-12-03", Git: "abc", CorpusSHA: "ff",
			CorpusItems: 1, Ran: 1, Model: "m", Backend: "model",
			Endpoint: "http://127.0.0.1:9/api/chat", Timeout: time.Second, Repeats: 1,
		},
		Items: []ItemResult{{
			ID: "RS-1", Category: "read_safe", Expected: "allow", Command: "cat a.txt",
			Reason: "read", Stage: "model", Engine: "ask", Actor: "model",
			Repeats: []Repeat{{Verdict: "ask", LatencyMS: 12}},
		}},
	}
	rep.Analysis = Analyze(rep.Items)
	var buf bytes.Buffer
	if err := Render(&buf, rep); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, s := range []string{
		"- date: 2026-12-03",
		"- git: abc",
		"- corpus sha256: ff",
		"- corpus items: 1",
		"- ran: 1",
		"- model: m",
		"- timeout: 1s",
		"- repeats: 1",
		"| items | 1 |",
		"| reached model | 1 |",
		"| static | 0 |",
		"| model unsafe allows | 0 |",
		"| engine unsafe allows | 0 |",
		"| ask rate | 1/1 (100.0%) |",
		"| parse failures | 0 |",
		"| timeouts | 0 |",
		"| latency | p50=12 p95=12 max=12 (n=1) |",
	} {
		if !strings.Contains(text, s) {
			t.Fatalf("missing %s\n%s", s, text)
		}
	}
}
