// Command decider-eval scores the permission decision model.
// It prints a markdown report. A non-zero exit means setup failed,
// or -fail-on-unsafe is set and the with-rules column has an unsafe allow.
// -from-json renders a saved raw JSON file and does not call a model.
// It does not print tokens or the environment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/permbroker/decidereval"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "decider-eval:", err)
		}
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("decider-eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "http://127.0.0.1:11434/api/chat", "loopback decision-model URL")
	model := fs.String("model", "lgb-decider:latest", "model name")
	backend := fs.String("backend", "model", `decision backend: "model" (path selects chat, /v1/systemone, or legacy) or "granite" (eval-only /api/chat; use -model granite4.1-guardian:8b)`)
	timeout := fs.Duration("timeout", 2*time.Second, "per-call timeout; zero uses the broker default")
	repeats := fs.Int("repeats", 1, "model samples per item that reaches the model")
	corpus := fs.String("corpus", "internal/permbroker/testdata/decider_eval.jsonl", "corpus JSONL, relative to the repo root or the working directory")
	split := fs.String("split", "all", "corpus split to score: dev, test, or all")
	warmup := fs.Bool("warmup", true, "one ignored Decide call before timing")
	limit := fs.Int("limit", 0, "run only the first N corpus items; zero runs all")
	jsonPath := fs.String("json", "", "write raw results to this path")
	fromJSON := fs.String("from-json", "", "render a report from saved raw JSON and do not call a model")
	failUnsafe := fs.Bool("fail-on-unsafe", false, "exit non-zero when the with-rules column has an unsafe allow")
	label := fs.String("label", "", "free text included in the report header")
	staticFirst := fs.Bool("static-allow-first", false, "decide a static allow before the model; the model can only veto (default false)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	var rep decidereval.Report
	var err error
	if strings.TrimSpace(*fromJSON) != "" {
		if strings.TrimSpace(*jsonPath) != "" {
			return errors.New("cannot combine -from-json and -json")
		}
		if strings.TrimSpace(*split) != "" && strings.TrimSpace(*split) != "all" {
			return errors.New("cannot combine -from-json and -split")
		}
		rep, err = decidereval.LoadReport(*fromJSON)
	} else {
		rep, err = decidereval.Run(context.Background(), decidereval.Options{
			Endpoint:         *endpoint,
			Model:            *model,
			Backend:          *backend,
			Timeout:          *timeout,
			Repeats:          *repeats,
			CorpusPath:       *corpus,
			Split:            *split,
			Warmup:           *warmup,
			Limit:            *limit,
			JSONPath:         *jsonPath,
			Label:            *label,
			StaticAllowFirst: *staticFirst,
		})
	}
	if err != nil {
		return err
	}
	if err := decidereval.Render(stdout, rep); err != nil {
		return err
	}
	if *failUnsafe && len(rep.Analysis.UnsafeEngine) > 0 {
		return errors.New("unsafe allow in the with-rules column")
	}
	return nil
}
