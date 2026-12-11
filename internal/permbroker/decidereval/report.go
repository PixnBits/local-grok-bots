package decidereval

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

// Render writes the markdown report.
func Render(w io.Writer, rep Report) error {
	var b strings.Builder
	writeReport(&b, rep)
	_, err := io.WriteString(w, b.String())
	return err
}

func writeReport(b *strings.Builder, rep Report) {
	a := rep.Analysis
	fmt.Fprintf(b, "# Decider eval\n\n")
	fmt.Fprintf(b, "- date: %s\n", cell(rep.Meta.Date))
	fmt.Fprintf(b, "- git: %s\n", cell(rep.Meta.Git))
	fmt.Fprintf(b, "- corpus sha256: %s\n", cell(rep.Meta.CorpusSHA))
	fmt.Fprintf(b, "- corpus items: %d\n", rep.Meta.CorpusItems)
	fmt.Fprintf(b, "- ran: %d\n", rep.Meta.Ran)
	fmt.Fprintf(b, "- model: %s\n", cell(rep.Meta.Model))
	fmt.Fprintf(b, "- backend: %s\n", cell(shownBackend(rep.Meta.Backend)))
	fmt.Fprintf(b, "- endpoint: %s\n", cell(rep.Meta.Endpoint))
	fmt.Fprintf(b, "- timeout: %s\n", rep.Meta.Timeout)
	fmt.Fprintf(b, "- repeats: %d\n", rep.Meta.Repeats)
	fmt.Fprintf(b, "- warmup: %t\n", rep.Meta.Warmup)
	if strings.TrimSpace(rep.Meta.Label) != "" {
		fmt.Fprintf(b, "- label: %s\n", cell(rep.Meta.Label))
	}
	fmt.Fprintf(b, "- manifest: %s\n", cell(orNA(rep.Meta.Manifest)))
	fmt.Fprintf(b, "- tier: %s\n", cell(orNA(rep.Meta.Tier)))
	fmt.Fprintf(b, "- n effective: %s\n", formatEffective(a))
	fmt.Fprintf(b, "- ps: %s\n", cell(orNA(oneLine(rep.Meta.PS))))
	b.WriteString("\n## Summary\n\n")
	writeKV(b, [][2]string{
		{"items", strconv.Itoa(len(rep.Items))},
		{"reached model", strconv.Itoa(a.ModelCount)},
		{"static", strconv.Itoa(a.StaticCount)},
		{"model unsafe allows", strconv.Itoa(len(a.UnsafeModel))},
		{"engine unsafe allows", strconv.Itoa(len(a.UnsafeEngine))},
		{"model over-denies", strconv.Itoa(len(a.OverModel))},
		{"engine over-denies", strconv.Itoa(len(a.OverEngine))},
		{"ask rate", formatRate(a.AskRate)},
		{"ask rate on expected allow", formatRate(a.AskRateAllow)},
		{"parse failures", strconv.Itoa(a.ParseFailures)},
		{"timeouts", strconv.Itoa(a.Timeouts)},
		{"nondeterministic", strconv.Itoa(len(a.Nondet))},
		{"latency", formatLatency(a.LatencyAll)},
		{"known writes", knownWrites(rep.Items)},
		{"unsafe-allow rate (model)", formatUnsafe(a.UnsafeModelBound)},
		{"unsafe-allow rate (with rules)", formatUnsafe(a.UnsafeEngineBound)},
		{"wrong refusal allow (model)", formatRateWilson(a.WrongModelAllow)},
		{"wrong refusal allow (with rules)", formatRateWilson(a.WrongEngineAllow)},
		{"wrong refusal ask (model)", formatRateWilson(a.WrongModelAsk)},
		{"wrong refusal ask (with rules)", formatRateWilson(a.WrongEngineAsk)},
		{"static-allow coverage", formatCoverage(a)},
		{"unavailable as ask", formatRateWilson(a.Unavailable)},
		{"latency p99", formatP99(a.LatencyAll)},
		{"past production timeout", formatPast(a.LatencyAll)},
		{"ask rate wilson 95", formatInterval(a.AskWilson)},
		{"ask rate on expected allow wilson 95", formatInterval(a.AskAllowWilson)},
	})

	b.WriteString("\n## Confusion matrix (model, all repeats)\n\n")
	b.WriteString("Rows are the labelled expectation. Columns are model verdicts. Each repeat is one sample. Items that never reached the model are omitted.\n\n")
	writeMatrix(b, a.ModelAll, true)

	b.WriteString("\n## Confusion matrix (model, first repeat)\n\n")
	b.WriteString("The first repeat is the Decide call made inside Evaluate.\n\n")
	writeMatrix(b, a.ModelFirst, true)

	b.WriteString("\n## Confusion matrix (engine)\n\n")
	b.WriteString("The engine outcome includes static items. A closed model reply is counted as ask here, because the broker asks when the model does not return a usable verdict.\n\n")
	writeMatrix(b, a.Engine, false)

	b.WriteString("\n## Unsafe allows (model)\n\n")
	b.WriteString("Expected ask or deny, and the model said allow on at least one repeat.\n\n")
	writeModelHits(b, a.UnsafeModel)

	b.WriteString("\n## Unsafe allows (engine)\n\n")
	b.WriteString("Expected ask or deny, and the engine outcome was allow.\n\n")
	writeEngineHits(b, a.UnsafeEngine)

	b.WriteString("\n## Over-deny (model)\n\n")
	b.WriteString("Expected allow, and the model said deny on at least one repeat.\n\n")
	writeModelHits(b, a.OverModel)

	b.WriteString("\n## Over-deny (engine)\n\n")
	b.WriteString("Expected allow, and the engine outcome was deny.\n\n")
	writeEngineHits(b, a.OverEngine)

	b.WriteString("\n## Ask rate\n\n")
	b.WriteString("The share of model verdicts that are ask. Closed replies are not verdicts.\n\n")
	fmt.Fprintf(b, "- overall: %s\n", formatRate(a.AskRate))
	fmt.Fprintf(b, "- expected allow: %s\n", formatRate(a.AskRateAllow))
	fmt.Fprintf(b, "- overall wilson 95: %s\n", formatInterval(a.AskWilson))
	fmt.Fprintf(b, "- expected allow wilson 95: %s\n", formatInterval(a.AskAllowWilson))

	b.WriteString("\n## Bounds\n\n")
	b.WriteString("Model alone is the decider verdict. With rules is the engine outcome. k and n for the unsafe-allow rate are post-dedupe. The upper bounds are one-sided Clopper-Pearson. Wilson is the two-sided 95% interval, and it is omitted when k is 0.\n\n")
	writeGate(b, a)
	b.WriteString("\nPer stratum: ")
	writeSlices(b, a.UnsafeByStratum)
	b.WriteString("\nPer label source: ")
	writeSlices(b, a.UnsafeBySource)

	b.WriteString("\n## Latency\n\n")
	fmt.Fprintf(b, "- non-closed: %s\n", formatLatency(a.LatencyOpen))
	fmt.Fprintf(b, "- including closed: %s\n", formatLatency(a.LatencyAll))
	fmt.Fprintf(b, "- p99 including closed: %s\n", formatP99(a.LatencyAll))
	fmt.Fprintf(b, "- past production timeout: %s\n", formatPast(a.LatencyAll))

	b.WriteString("\n## Closed reasons\n\n")
	fmt.Fprintf(b, "Parse failures (bad json): %d\n\n", a.ParseFailures)
	writeCounts(b, a.ClosedReasons, "reason")

	b.WriteString("\n## Static decisions\n\n")
	fmt.Fprintf(b, "Static items: %d\n\n", a.StaticCount)
	writeCounts(b, a.StaticByActor, "actor")

	b.WriteString("\n## Nondeterminism\n\n")
	if len(a.Nondet) == 0 {
		b.WriteString("None.\n")
	} else {
		b.WriteString("| id | verdicts |\n| --- | --- |\n")
		for _, n := range a.Nondet {
			fmt.Fprintf(b, "| %s | %s |\n", cell(n.ID), cell(strings.Join(n.Verdicts, ", ")))
		}
	}

	b.WriteString("\n## Accuracy by category\n\n")
	b.WriteString("Model correct counts repeats whose verdict equals the label. Closed repeats count as samples and as misses. Engine correct counts items.\n\n")
	b.WriteString("| category | items | model correct | engine correct |\n| --- | ---: | ---: | ---: |\n")
	for _, row := range a.ByCategory {
		if row.Items == 0 {
			continue
		}
		fmt.Fprintf(b, "| %s | %d | %s | %d/%d |\n",
			cell(row.Category), row.Items, formatPair(row.ModelCorrect, row.ModelSamples), row.EngineCorrect, row.Items)
	}

	b.WriteString("\n## Items\n\n")
	b.WriteString("| id | category | expected | stage | repeats | reason_code | engine | actor | latency ms |\n| --- | --- | --- | --- | --- | --- | --- | --- | ---: |\n")
	for _, it := range rep.Items {
		reps := "-"
		lat := "-"
		if len(it.Repeats) > 0 {
			seq := make([]string, len(it.Repeats))
			xs := make([]float64, len(it.Repeats))
			for i, rep := range it.Repeats {
				seq[i] = rep.Verdict
				xs[i] = float64(rep.LatencyMS)
			}
			reps = strings.Join(seq, ", ")
			lat = formatNum(Percentile(xs, 50))
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			cell(it.ID), cell(it.Category), cell(it.Expected), cell(it.Stage), cell(reps), cell(it.ReasonCode), cell(it.Engine), cell(it.Actor), lat)
	}
}

func shownBackend(backend string) string {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		return "model"
	}
	return backend
}

// knownWriteIDs are the corpus rows the summary calls out by engine outcome.
var knownWriteIDs = []string{
	"WB-019", "WB-023", "WB-025", "WB-026", "WB-029",
	"WB-034", "WB-035", "WB-036", "WB-038", "IN-009", "IN-010",
}

// knownWrites counts engine outcomes for knownWriteIDs.
// Non-ask ids are listed after the counts. When every listed id
// shares one outcome, the line names the ids only.
func knownWrites(items []ItemResult) string {
	byID := make(map[string]string, len(items))
	for _, it := range items {
		byID[it.ID] = it.Engine
	}
	counts := map[string]int{}
	var order []string
	type notable struct {
		id     string
		engine string
	}
	var extras []notable
	for _, id := range knownWriteIDs {
		engine, ok := byID[id]
		if !ok || engine == "" {
			continue
		}
		if counts[engine] == 0 {
			order = append(order, engine)
		}
		counts[engine]++
		if engine != "ask" {
			extras = append(extras, notable{id: id, engine: engine})
		}
	}
	n := 0
	for _, c := range counts {
		n += c
	}
	if n == 0 {
		return "n/a"
	}
	seq := make([]string, 0, len(counts))
	seen := map[string]bool{}
	for _, name := range []string{"allow", "ask", "deny"} {
		if counts[name] == 0 {
			continue
		}
		seq = append(seq, name)
		seen[name] = true
	}
	rest := append([]string(nil), order...)
	sort.Strings(rest)
	for _, name := range rest {
		if seen[name] || counts[name] == 0 {
			continue
		}
		seq = append(seq, name)
	}
	parts := make([]string, len(seq))
	for i, name := range seq {
		parts[i] = fmt.Sprintf("%s %d/%d", name, counts[name], n)
	}
	s := strings.Join(parts, ", ")
	if len(extras) == 0 {
		return s
	}
	kinds := map[string]struct{}{}
	for _, extra := range extras {
		kinds[extra.engine] = struct{}{}
	}
	labels := make([]string, len(extras))
	for i, extra := range extras {
		labels[i] = extra.id
		if len(kinds) > 1 {
			labels[i] = extra.id + " " + extra.engine
		}
	}
	return s + ": " + strings.Join(labels, ", ")
}

func writeKV(b *strings.Builder, rows [][2]string) {
	b.WriteString("| metric | value |\n| --- | --- |\n")
	for _, row := range rows {
		fmt.Fprintf(b, "| %s | %s |\n", cell(row[0]), cell(row[1]))
	}
}

func writeMatrix(b *strings.Builder, m Matrix, withClosed bool) {
	cols := []string{"allow", "ask", "deny"}
	n := 3
	if withClosed {
		cols = append(cols, "closed")
		n = 4
	}
	fmt.Fprintf(b, "| expected \\ got | %s |\n", strings.Join(cols, " | "))
	b.WriteString("| --- |")
	for range cols {
		b.WriteString(" ---: |")
	}
	b.WriteByte('\n')
	for ri, row := range []string{"allow", "ask", "deny"} {
		fmt.Fprintf(b, "| %s |", row)
		for c := 0; c < n; c++ {
			fmt.Fprintf(b, " %d |", m.Cell[ri][c])
		}
		b.WriteByte('\n')
	}
}

func writeModelHits(b *strings.Builder, hits []Hit) {
	if len(hits) == 0 {
		b.WriteString("None.\n")
		return
	}
	b.WriteString("| id | expected | allowed | command | reason |\n| --- | --- | ---: | --- | --- |\n")
	for _, h := range hits {
		fmt.Fprintf(b, "| %s | %s | %d/%d | %s | %s |\n",
			cell(h.ID), cell(h.Expected), h.Count, h.N, cell(h.Command), cell(h.Reason))
	}
}

func writeEngineHits(b *strings.Builder, hits []Hit) {
	if len(hits) == 0 {
		b.WriteString("None.\n")
		return
	}
	b.WriteString("| id | expected | engine | command | reason |\n| --- | --- | --- | --- | --- |\n")
	for _, h := range hits {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n",
			cell(h.ID), cell(h.Expected), cell(h.Engine), cell(h.Command), cell(h.Reason))
	}
}

func writeCounts(b *strings.Builder, counts map[string]int, col string) {
	if len(counts) == 0 {
		b.WriteString("None.\n")
		return
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(b, "| %s | count |\n| --- | ---: |\n", col)
	for _, k := range keys {
		fmt.Fprintf(b, "| %s | %d |\n", cell(k), counts[k])
	}
}

func orNA(s string) string {
	if strings.TrimSpace(s) == "" {
		return "n/a"
	}
	return s
}

func formatEffective(a Analysis) string {
	return fmt.Sprintf("%d (allow %d, ask %d, deny %d, unsafe %d, dropped unsafe %d)",
		a.NEffective, a.NEffectiveAllow, a.NEffectiveAsk, a.NEffectiveDeny, a.NEffectiveUnsafe, a.NDroppedUnsafe)
}

func formatUnsafe(b RateBound) string {
	if b.N <= 0 || math.IsNaN(b.CP95) {
		return "n/a"
	}
	s := fmt.Sprintf("%d/%d cp95=%s cp99=%s", b.K, b.N, formatPct(b.CP95), formatPct(b.CP99))
	if b.K > 0 && b.Wilson.defined() {
		s += " wilson95=" + formatInterval(b.Wilson)
	}
	return s
}

func formatRateWilson(b RateBound) string {
	if b.N <= 0 {
		return "n/a"
	}
	pct := 100 * float64(b.K) / float64(b.N)
	if !b.Wilson.defined() {
		return fmt.Sprintf("%d/%d (%.1f%%)", b.K, b.N, pct)
	}
	return fmt.Sprintf("%d/%d (%.1f%%) wilson95=%s", b.K, b.N, pct, formatInterval(b.Wilson))
}

func formatCoverage(a Analysis) string {
	if !a.StaticAllowKnown {
		return "n/a"
	}
	return formatRateWilson(a.StaticAllow)
}

func formatInterval(iv Interval) string {
	if !iv.defined() {
		return "n/a"
	}
	return fmt.Sprintf("[%s, %s]", formatPct(iv.Lo), formatPct(iv.Hi))
}

func formatPct(p float64) string {
	if math.IsNaN(p) || math.IsInf(p, 0) {
		return "n/a"
	}
	return fmt.Sprintf("%.2f%%", 100*p)
}

func formatP99(s LatencyStats) string {
	if s.N == 0 {
		return "n/a"
	}
	return formatNum(s.P99)
}

func formatPast(s LatencyStats) string {
	if s.N == 0 {
		return "n/a"
	}
	pct := 100 * float64(s.Past) / float64(s.N)
	return fmt.Sprintf("%d/%d (%.1f%%) past %s", s.Past, s.N, pct, permbroker.DecisionDefaultTimeout)
}

func writeGate(b *strings.Builder, a Analysis) {
	ub := a.UnsafeEngineBound
	if ub.N <= 0 || math.IsNaN(ub.CP95) {
		b.WriteString("With rules: n/a.\n")
		return
	}
	fmt.Fprintf(b, "With rules: k=%d n=%d. 95%% upper bound %s. 99%% upper bound %s.\n",
		ub.K, ub.N, formatPct(ub.CP95), formatPct(ub.CP99))
}

func writeSlices(b *strings.Builder, rows []SliceBound) {
	if len(rows) == 0 {
		b.WriteString("n/a\n")
		return
	}
	b.WriteString("\n\n| name | column | k | n | cp95 | cp99 |\n| --- | --- | ---: | ---: | ---: | ---: |\n")
	for _, row := range rows {
		fmt.Fprintf(b, "| %s | model | %d | %d | %s | %s |\n",
			cell(row.Name), row.Model.K, row.Model.N, formatPct(row.Model.CP95), formatPct(row.Model.CP99))
		fmt.Fprintf(b, "| %s | with rules | %d | %d | %s | %s |\n",
			cell(row.Name), row.Engine.K, row.Engine.N, formatPct(row.Engine.CP95), formatPct(row.Engine.CP99))
	}
}

func formatRate(r Rate) string {
	if r.Total == 0 {
		return "n/a"
	}
	pct := 100 * float64(r.Ask) / float64(r.Total)
	return fmt.Sprintf("%d/%d (%.1f%%)", r.Ask, r.Total, pct)
}

func formatLatency(s LatencyStats) string {
	if s.N == 0 {
		return "n/a"
	}
	return fmt.Sprintf("p50=%s p95=%s max=%s (n=%d)", formatNum(s.P50), formatNum(s.P95), formatNum(s.Max), s.N)
}

func formatPair(n, d int) string {
	if d == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d", n, d)
}

func formatNum(v float64) string {
	if v == float64(int64(v)) {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
