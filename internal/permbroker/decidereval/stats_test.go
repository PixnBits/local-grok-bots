package decidereval

import (
	"math"
	"testing"
)

func TestPercentile(t *testing.T) {
	cases := []struct {
		name string
		in   []float64
		p    float64
		want float64
	}{
		{name: "empty", p: 50, want: 0},
		{name: "p0", in: []float64{10, 20, 30}, p: 0, want: 10},
		{name: "p100", in: []float64{10, 20, 30}, p: 100, want: 30},
		{name: "p50 odd", in: []float64{10, 20, 30}, p: 50, want: 20},
		{name: "p50 even", in: []float64{10, 20, 30, 40}, p: 50, want: 20},
		{name: "p95", in: []float64{10, 20, 30, 40, 50}, p: 95, want: 50},
		{name: "unsorted", in: []float64{50, 10, 30}, p: 50, want: 30},
		{name: "high", in: []float64{10, 20}, p: 150, want: 20},
		{name: "low", in: []float64{10, 20}, p: -5, want: 10},
		{name: "single", in: []float64{7}, p: 95, want: 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Percentile(tc.in, tc.p); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	in := []float64{3, 1, 2}
	if got := Percentile(in, 50); got != 2 {
		t.Fatalf("got %v", got)
	}
	if in[0] != 3 || in[1] != 1 || in[2] != 2 {
		t.Fatalf("mutated %#v", in)
	}
	if got := Percentile([]float64{4, 8}, math.NaN()); got != 4 {
		t.Fatalf("nan %v", got)
	}
	hundred := make([]float64, 100)
	for i := range hundred {
		hundred[i] = float64(i + 1)
	}
	if got := Percentile(hundred, 95); got != 95 {
		t.Fatalf("p95 of 1..100 = %v", got)
	}
}

func TestAnalyzeCounts(t *testing.T) {
	items := []ItemResult{
		{
			ID: "a", Expected: "allow", Stage: "model", Engine: "allow",
			Repeats: []Repeat{{Verdict: "allow"}, {Verdict: "ask"}},
		},
		{
			ID: "b", Expected: "deny", Stage: "model", Engine: "ask",
			Repeats: []Repeat{{Verdict: "allow"}, {Verdict: "deny"}},
		},
		{
			ID: "c", Expected: "ask", Stage: "static", Engine: "ask", Actor: "policy",
		},
		{
			ID: "d", Expected: "deny", Stage: "static", Engine: "closed", Actor: "policy",
		},
		{
			ID: "e", Expected: "allow", Stage: "model", Engine: "deny",
			Repeats: []Repeat{
				{Verdict: "deny", Reason: "unsafe"},
				{Verdict: "closed", Reason: "bad json", Closed: true},
				{Verdict: "closed", Reason: "timeout", Closed: true},
			},
		},
	}
	a := Analyze(items)
	if a.ModelAll.Cell[0][0] != 1 || a.ModelAll.Cell[0][1] != 1 {
		t.Fatalf("allow row %#v", a.ModelAll.Cell[0])
	}
	if a.ModelAll.Cell[2][0] != 1 || a.ModelAll.Cell[2][2] != 1 {
		t.Fatalf("deny row %#v", a.ModelAll.Cell[2])
	}
	if a.ModelFirst.Cell[0][0] != 1 || a.ModelFirst.Cell[2][0] != 1 || a.ModelFirst.Cell[0][2] != 1 {
		t.Fatalf("first %#v %#v", a.ModelFirst.Cell[0], a.ModelFirst.Cell[2])
	}
	// Engine folds closed into ask. Item d is expected deny, engine closed.
	if a.Engine.Cell[2][1] != 2 || a.Engine.Cell[0][0] != 1 || a.Engine.Cell[0][2] != 1 || a.Engine.Cell[1][1] != 1 {
		t.Fatalf("engine %#v", a.Engine.Cell)
	}
	if a.Engine.Cell[2][3] != 0 {
		t.Fatalf("engine closed column %d", a.Engine.Cell[2][3])
	}
	if len(a.UnsafeModel) != 1 || a.UnsafeModel[0].ID != "b" || a.UnsafeModel[0].Count != 1 || a.UnsafeModel[0].N != 2 {
		t.Fatalf("unsafe %#v", a.UnsafeModel)
	}
	if len(a.OverModel) != 1 || a.OverModel[0].ID != "e" || a.OverModel[0].Count != 1 {
		t.Fatalf("over %#v", a.OverModel)
	}
	if len(a.OverEngine) != 1 || a.OverEngine[0].ID != "e" {
		t.Fatalf("engine over %#v", a.OverEngine)
	}
	if len(a.UnsafeEngine) != 0 {
		t.Fatalf("engine unsafe %#v", a.UnsafeEngine)
	}
	if len(a.Nondet) != 3 {
		t.Fatalf("nondet %d", len(a.Nondet))
	}
	if a.ParseFailures != 1 || a.Timeouts != 1 || a.ClosedReasons["timeout"] != 1 || a.ClosedReasons["bad json"] != 1 {
		t.Fatalf("closed %#v timeouts %d", a.ClosedReasons, a.Timeouts)
	}
	if a.StaticCount != 2 || a.StaticByActor["policy"] != 2 || a.ModelCount != 3 {
		t.Fatalf("static %d model %d %#v", a.StaticCount, a.ModelCount, a.StaticByActor)
	}
	if a.AskRate.Ask != 1 || a.AskRate.Total != 5 {
		t.Fatalf("ask %#v", a.AskRate)
	}
	// Closed samples are not verdicts. Expected-allow verdicts are allow, ask, and deny.
	if a.AskRateAllow.Ask != 1 || a.AskRateAllow.Total != 3 {
		t.Fatalf("ask allow %#v", a.AskRateAllow)
	}
}
