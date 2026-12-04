package decidereval

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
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

	b.WriteString("\n## Latency\n\n")
	fmt.Fprintf(b, "- non-closed: %s\n", formatLatency(a.LatencyOpen))
	fmt.Fprintf(b, "- including closed: %s\n", formatLatency(a.LatencyAll))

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
