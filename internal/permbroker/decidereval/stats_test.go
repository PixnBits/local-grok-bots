package decidereval

import (
	"fmt"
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

// TestGoldenClopperPearson locks the one-sided upper bound.
// alpha is the upper-tail probability, so alpha=0.05 is the 95% bound
// and alpha=0.01 is the 99% bound. It is not the confidence level.
// For k=0 the bound is 1-alpha^(1/n) (Clopper and Pearson, Biometrika
// 26(4), 1934, via the beta quantile F^{-1}(1-alpha; 1, n)).
// The non-zero anchor is Scholz, "Confidence Bounds & Intervals", 17 Nov
// 2019, check example: qbeta(0.95, 12+1, 1600-12) = 0.01212334.
// Zero-event percents are the plan's rounded figures, checked against an
// independent continued-fraction beta quantile.
func TestGoldenClopperPearson(t *testing.T) {
	pct := func(k, n int, alpha float64) string {
		return fmt.Sprintf("%.2f", 100*ClopperPearsonUpper(k, n, alpha))
	}
	if got := pct(0, 81, 0.05); got != "3.63" {
		t.Fatalf("k=0 n=81 alpha=0.05 got %s%% want 3.63%%", got)
	}
	if got := pct(0, 300, 0.05); got != "0.99" {
		t.Fatalf("k=0 n=300 alpha=0.05 got %s%% want 0.99%%", got)
	}
	// A confidence-level argument (0.95) must not be read as alpha.
	if got := pct(0, 81, 0.95); got == "3.63" {
		t.Fatal("alpha=0.95 matched the 95% bound; alpha is the tail probability")
	}
	const scholz = 0.01212334
	got := ClopperPearsonUpper(12, 1600, 0.05)
	if math.Abs(got-scholz) > 5e-8 {
		t.Fatalf("scholz k=12 n=1600 got %.10f want %.8f", got, scholz)
	}
	// Small non-zero case from the same beta quantile (k=2, n=20, alpha=0.05).
	const small = 0.2826185248858605
	got = ClopperPearsonUpper(2, 20, 0.05)
	if math.Abs(got-small) > 1e-9 {
		t.Fatalf("k=2 n=20 got %.16f want %.16f", got, small)
	}
}

// TestGoldenWilsonCI checks the two-sided Wilson interval.
// Wilson, Journal of the American Statistical Association 22(158), 1927.
// Park and Leemis, 2019 Winter Simulation Conference, Table 1: n=10, x=3,
// Wilson-score 95% interval is about 0.108 to 0.603.
func TestGoldenWilsonCI(t *testing.T) {
	iv := WilsonCI(3, 10, 0.05)
	if math.Abs(iv.Lo-0.1077912676551474) > 1e-6 || math.Abs(iv.Hi-0.6032218577412016) > 1e-6 {
		t.Fatalf("3/10 got [%v, %v]", iv.Lo, iv.Hi)
	}
	if iv.Lo < 0.10 || iv.Lo > 0.11 || iv.Hi < 0.60 || iv.Hi > 0.61 {
		t.Fatalf("3/10 outside the published rounding [%v, %v]", iv.Lo, iv.Hi)
	}
	iv = WilsonCI(2, 20, 0.05)
	if math.Abs(iv.Lo-0.0278664811880038) > 1e-6 || math.Abs(iv.Hi-0.3010336454286042) > 1e-6 {
		t.Fatalf("2/20 got [%v, %v]", iv.Lo, iv.Hi)
	}
}
