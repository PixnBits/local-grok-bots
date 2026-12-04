// Command decider-eval scores the permission decision model.
// It prints a markdown report and exits 0 even when the report
// lists unsafe allows. A non-zero exit means setup failed.
// It does not print tokens or the environment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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
	repeats := fs.Int("repeats", 3, "model samples per item that reaches the model")
	corpus := fs.String("corpus", "internal/permbroker/testdata/decider_eval.jsonl", "corpus JSONL, relative to the repo root or the working directory")
	warmup := fs.Bool("warmup", true, "one ignored Decide call before timing")
	limit := fs.Int("limit", 0, "run only the first N corpus items; zero runs all")
	jsonPath := fs.String("json", "", "write raw results to this path")
	label := fs.String("label", "", "free text included in the report header")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	rep, err := decidereval.Run(context.Background(), decidereval.Options{
		Endpoint:   *endpoint,
		Model:      *model,
		Backend:    *backend,
		Timeout:    *timeout,
		Repeats:    *repeats,
		CorpusPath: *corpus,
		Warmup:     *warmup,
		Limit:      *limit,
		JSONPath:   *jsonPath,
		Label:      *label,
	})
	if err != nil {
		return err
	}
	return decidereval.Render(stdout, rep)
}
