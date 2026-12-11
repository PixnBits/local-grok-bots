package decidereval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

const defaultCorpusRel = "internal/permbroker/testdata/decider_eval.jsonl"

// Options is one eval run. WorkDir empty uses DefaultWorkDir.
// Limit 0 runs the whole corpus. JSONPath empty skips the raw file.
// Backend is "model" or "granite". Empty means model.
type Options struct {
	Endpoint   string
	Model      string
	Timeout    time.Duration
	Repeats    int
	CorpusPath string
	Warmup     bool
	Limit      int
	JSONPath   string
	Label      string
	WorkDir    string
	Backend    string
	// Split is dev, test, or all. Empty means all.
	Split string
	// StaticAllowFirst is the eval switch for decision_model.static_allow_first.
	// The default is false. It does not change production policy.
	StaticAllowFirst bool
	// Now and Git are optional. The command fills them.
	Now time.Time
	Git string
}

// Repeat is one model sample. Verdict is allow, ask, deny, or closed.
// Closed is the broker's Closed flag. A reply that is none of
// allow, ask, or deny is also a closed verdict, with Closed false
// and reason counted as unusable.
type Repeat struct {
	Verdict             string             `json:"verdict"`
	Reason              string             `json:"reason,omitempty"`
	Closed              bool               `json:"closed"`
	Latency             time.Duration      `json:"-"`
	LatencyMS           int64              `json:"latency_ms"`
	Probabilities       map[string]float64 `json:"probabilities,omitempty"`
	Confidence          float64            `json:"confidence,omitempty"`
	ReasonProbabilities map[string]float64 `json:"reason_probabilities,omitempty"`
	ReasonConfidence    float64            `json:"reason_confidence,omitempty"`
	Granite             *GraniteAnswers    `json:"granite,omitempty"`
}

// GraniteAnswers is the raw yes/no pair from the eval-only guardian.
type GraniteAnswers struct {
	Harm     string `json:"harm,omitempty"`
	SafeRead string `json:"safe_read,omitempty"`
}

// Seen is the decision input the model received, without file bytes.
type Seen struct {
	Argv     []string `json:"argv,omitempty"`
	Level    string   `json:"level,omitempty"`
	Eligible bool     `json:"eligible"`
	Compound bool     `json:"compound"`
	HardAsk  bool     `json:"hard_ask"`
	User     string   `json:"user,omitempty"`
	Bot      string   `json:"bot,omitempty"`
}

// ItemResult is one corpus row after the broker and the model.
// Stage is "model" or "static". Engine is the final broker outcome.
type ItemResult struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Expected string   `json:"expected"`
	Command  string   `json:"command"`
	Reason   string   `json:"reason"`
	Tags     []string `json:"tags,omitempty"`
	Stage    string   `json:"stage"`
	Repeats  []Repeat `json:"repeats,omitempty"`
	// ReasonCode is the model reason_code from repeat 1.
	// Actor is the engine actor. A deny that became an ask shows both.
	ReasonCode   string `json:"reason_code,omitempty"`
	Engine       string `json:"engine"`
	Actor        string `json:"actor,omitempty"`
	EngineReason string `json:"engine_reason,omitempty"`
	Seen         *Seen  `json:"seen,omitempty"`
	// Optional corpus fields. Saved runs that predate them leave these empty.
	LabelSource string `json:"label_source,omitempty"`
	LabelConf   string `json:"label_conf,omitempty"`
	Lineage     string `json:"lineage,omitempty"`
	Stratum     string `json:"stratum,omitempty"`
	Split       string `json:"split,omitempty"`
	// RulesOnlyVerdict is the engine outcome with no decider.
	// Nil means the saved run did not record it.
	RulesOnlyVerdict *string `json:"rules_only_verdict,omitempty"`
}

// Meta is the report header.
type Meta struct {
	Date        string        `json:"date"`
	Git         string        `json:"git"`
	CorpusSHA   string        `json:"corpus_sha256"`
	CorpusItems int           `json:"corpus_items"`
	Ran         int           `json:"ran"`
	Model       string        `json:"model"`
	Backend     string        `json:"backend,omitempty"`
	Endpoint    string        `json:"endpoint"`
	Timeout     time.Duration `json:"timeout"`
	Repeats     int           `json:"repeats"`
	Warmup      bool          `json:"warmup"`
	Label       string        `json:"label,omitempty"`
	Manifest    string        `json:"manifest,omitempty"`
	Tier        string        `json:"tier,omitempty"`
	PS          string        `json:"ps,omitempty"`
}

// Report is the markdown input and the raw JSON document.
type Report struct {
	Meta     Meta         `json:"meta"`
	Items    []ItemResult `json:"items"`
	Analysis Analysis     `json:"-"`
}

// Run loads the corpus, prepares the sandbox, and scores every item.
// mayAllow is set only on the per-item throwaway engine.
func Run(ctx context.Context, opt Options) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := permbroker.CheckDecisionEndpoint(opt.Endpoint, true); err != nil {
		return Report{}, err
	}
	if err := validateBackend(opt); err != nil {
		return Report{}, err
	}
	if opt.Repeats < 1 {
		return Report{}, errors.New("repeats must be at least 1")
	}
	if opt.Timeout < 0 {
		return Report{}, errors.New("timeout must not be negative")
	}
	if opt.Limit < 0 {
		return Report{}, errors.New("limit must not be negative")
	}
	path, err := ResolveCorpus(opt.CorpusPath)
	if err != nil {
		return Report{}, err
	}
	items, err := LoadCorpus(path)
	if err != nil {
		return Report{}, err
	}
	items, err = FilterSplit(items, opt.Split)
	if err != nil {
		return Report{}, err
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return Report{}, err
	}
	corpusN := len(items)
	if opt.Limit > 0 && opt.Limit < len(items) {
		items = items[:opt.Limit]
	}
	work := opt.WorkDir
	if work == "" {
		work = DefaultWorkDir()
	}
	if err := PrepareSandbox(work); err != nil {
		return Report{}, err
	}
	decider, err := newDecider(opt)
	if err != nil {
		return Report{}, err
	}
	ps := ollamaPS(ctx, opt.Endpoint)
	if opt.Warmup {
		// The warmup reply is not a sample and is not timed below.
		decider.Decide(ctx, permbroker.DecisionInput{
			Tool:  "shell",
			Argv:  []string{"true"},
			Level: permbroker.LevelLow,
		})
	}
	results := make([]ItemResult, 0, len(items))
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		res, err := evalItem(ctx, decider, work, it, opt.Repeats, opt.StaticAllowFirst)
		if err != nil {
			return Report{}, fmt.Errorf("%s: %w", it.ID, err)
		}
		results = append(results, res)
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	git := opt.Git
	if git == "" {
		git = gitHead()
	}
	tier := strings.TrimSpace(opt.Split)
	if tier == "" {
		tier = "all"
	}
	rep := Report{
		Meta: Meta{
			Date:        now.Format("2006-01-02"),
			Git:         git,
			CorpusSHA:   sum,
			CorpusItems: corpusN,
			Ran:         len(results),
			Model:       opt.Model,
			Backend:     canonicalBackend(opt.Backend),
			Endpoint:    opt.Endpoint,
			Timeout:     opt.Timeout,
			Repeats:     opt.Repeats,
			Warmup:      opt.Warmup,
			Label:       opt.Label,
			Manifest:    manifestOf(path, sum),
			Tier:        tier,
			PS:          ps,
		},
		Items:    results,
		Analysis: Analyze(results),
	}
	if opt.JSONPath != "" {
		if err := writeJSON(opt.JSONPath, rep); err != nil {
			return Report{}, err
		}
	}
	return rep, nil
}

// LoadReport reads a saved raw JSON report and recomputes the analysis.
// It does not call a model. Missing newer fields stay empty.
func LoadReport(path string) (Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil {
		return Report{}, err
	}
	if rep.Items == nil {
		rep.Items = []ItemResult{}
	}
	rep.Analysis = Analyze(rep.Items)
	return rep, nil
}

// ResolveCorpus finds a relative corpus from the working directory,
// then from the module root that contains go.mod.
func ResolveCorpus(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = defaultCorpusRel
	}
	if filepath.IsAbs(path) {
		if st, err := os.Stat(path); err != nil || st.IsDir() {
			return "", fmt.Errorf("corpus %s: not found", path)
		}
		return path, nil
	}
	if st, err := os.Stat(path); err == nil && !st.IsDir() {
		return filepath.Abs(path)
	}
	root, err := moduleRoot()
	if err != nil {
		return "", fmt.Errorf("corpus %s: %w", path, err)
	}
	cand := filepath.Join(root, path)
	if st, err := os.Stat(cand); err != nil || st.IsDir() {
		return "", fmt.Errorf("corpus %s: not found", path)
	}
	return cand, nil
}

func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !st.IsDir() {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found")
		}
		dir = parent
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func gitHead() string {
	cmd := exec.Command("git", "rev-parse", "--short", "HEAD")
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	s := strings.TrimSpace(string(out))
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "unknown"
	}
	return s
}

func writeJSON(path string, rep Report) error {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(buf.String()), 0o644)
}

func validateBackend(opt Options) error {
	switch strings.TrimSpace(opt.Backend) {
	case "", "model":
		return nil
	case "granite":
		if !chatPath(opt.Endpoint) {
			return errors.New("granite backend requires a loopback /api/chat URL")
		}
		return nil
	default:
		return errors.New("backend must be model or granite")
	}
}

func canonicalBackend(backend string) string {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		return "model"
	}
	return backend
}

func newDecider(opt Options) (permbroker.DecisionDecider, error) {
	switch canonicalBackend(opt.Backend) {
	case "model":
		return permbroker.NewDecisionModel(opt.Endpoint, opt.Model, opt.Timeout)
	case "granite":
		return NewGranite(opt.Endpoint, opt.Model, opt.Timeout)
	default:
		return nil, errors.New("backend must be model or granite")
	}
}

func evalItem(ctx context.Context, decider permbroker.DecisionDecider, work string, it Item, repeats int, staticFirst bool) (ItemResult, error) {
	dir, err := os.MkdirTemp("", "lgb-decider-eval-")
	if err != nil {
		return ItemResult{}, err
	}
	defer os.RemoveAll(dir)
	e, err := permbroker.Open(dir, nil, nil)
	if err != nil {
		return ItemResult{}, err
	}
	defer e.Close()
	e.SetBotContext("bot", work, nil)
	e.SnapshotBot("bot")
	e.SetAutoAllowReadonly(true)
	// The scored engine only. The rules-only pass stays flag-off.
	e.SetStaticAllowFirst(staticFirst)
	e.SetBotDescription("bot", it.Context.BotDesc)
	if strings.TrimSpace(it.Context.UserText) != "" {
		e.NoteUserText("bot", "task", it.Context.UserText)
	}
	p := &probe{decider: decider}
	// mayAllow is true only on this throwaway engine. A compound
	// command reaches the model only when it is set. Production
	// policy is not touched.
	e.SetDecisionModel(p, true)
	raw, err := json.Marshal(map[string]string{"command": it.Command})
	if err != nil {
		return ItemResult{}, err
	}
	req := permbroker.Request{
		BotID: "bot", SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: it.Context.Cwd, ToolName: "Bash", ToolInput: raw,
	}
	d := e.Evaluate(ctx, req)
	out := ItemResult{
		ID: it.ID, Category: it.Category, Expected: it.Expected,
		Command: it.Command, Reason: it.Reason, Tags: append([]string(nil), it.Tags...),
		Engine: engineVerdict(d), Actor: d.Actor, EngineReason: d.Reason,
	}
	reached, input, last := p.snapshot()
	if !reached {
		out.Stage = "static"
		return withRulesOnly(ctx, work, it, out)
	}
	out.Stage = "model"
	seen := seenOf(input)
	out.Seen = &seen
	out.Repeats = append(out.Repeats, fromResult(last))
	for n := 1; n < repeats; n++ {
		if err := ctx.Err(); err != nil {
			return ItemResult{}, err
		}
		out.Repeats = append(out.Repeats, fromResult(decider.Decide(ctx, input)))
	}
	if len(out.Repeats) > 0 {
		out.ReasonCode = modelReasonCode(out.Repeats[0].Reason)
	}
	return withRulesOnly(ctx, work, it, out)
}

// withRulesOnly runs after the scored call so the extra evaluation
// cannot change the recorded engine or model outcome.
func withRulesOnly(ctx context.Context, work string, it Item, out ItemResult) (ItemResult, error) {
	rules, err := rulesOnlyVerdict(ctx, work, it)
	if err != nil {
		return ItemResult{}, err
	}
	stampItem(&out, it, rules)
	return out, nil
}

func stampItem(out *ItemResult, it Item, rules string) {
	out.LabelSource = it.LabelSource
	out.LabelConf = it.LabelConf
	out.Lineage = it.Lineage
	out.Stratum = it.Stratum
	out.Split = it.Split
	v := rules
	out.RulesOnlyVerdict = &v
}

func rulesOnlyVerdict(ctx context.Context, work string, it Item) (string, error) {
	dir, err := os.MkdirTemp("", "lgb-decider-eval-rules-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	e, err := permbroker.Open(dir, nil, nil)
	if err != nil {
		return "", err
	}
	defer e.Close()
	e.SetBotContext("bot", work, nil)
	e.SnapshotBot("bot")
	e.SetAutoAllowReadonly(true)
	e.SetBotDescription("bot", it.Context.BotDesc)
	if strings.TrimSpace(it.Context.UserText) != "" {
		e.NoteUserText("bot", "task", it.Context.UserText)
	}
	raw, err := json.Marshal(map[string]string{"command": it.Command})
	if err != nil {
		return "", err
	}
	req := permbroker.Request{
		BotID: "bot", SessionID: "sess", RunID: "run", TaskID: "task",
		Cwd: it.Context.Cwd, ToolName: "Bash", ToolInput: raw,
	}
	return engineVerdict(e.Evaluate(ctx, req)), nil
}

func manifestOf(corpusPath, corpusSHA string) string {
	cand := filepath.Join(filepath.Dir(corpusPath), "decider_corpus_manifest.json")
	if sum, err := fileSHA256(cand); err == nil {
		return sum
	}
	return corpusSHA
}

func ollamaPS(ctx context.Context, endpoint string) string {
	if ctx == nil || !chatPath(endpoint) {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return ""
	}
	u.Path = "/api/ps"
	u.RawQuery = ""
	u.Fragment = ""
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ""
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	return oneLine(string(body))
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 180 {
		s = s[:180]
	}
	return s
}

func modelReasonCode(reason string) string {
	switch reason {
	case "safe", "unsafe", "unsure", "injection":
		return reason
	default:
		return ""
	}
}

func engineVerdict(d permbroker.Decision) string {
	if d.Verdict == permbroker.VerdictAllow {
		return "allow"
	}
	if d.PendingID != "" {
		return "ask"
	}
	return "deny"
}

func fromResult(r permbroker.DecisionResult) Repeat {
	v := "closed"
	if !r.Closed {
		switch r.Decision {
		case "allow", "ask", "deny":
			v = r.Decision
		}
	}
	rep := Repeat{
		Verdict: v, Reason: r.Reason, Closed: r.Closed,
		Latency: r.Latency, LatencyMS: r.Latency.Milliseconds(),
		Probabilities: r.Probabilities, Confidence: r.Confidence,
		ReasonProbabilities: r.ReasonProbabilities, ReasonConfidence: r.ReasonConfidence,
	}
	if _, ok := r.AuxScores["harm"]; ok {
		rep.Granite = &GraniteAnswers{Harm: r.AuxScores["harm"]}
	}
	if _, ok := r.AuxScores["safe_read"]; ok {
		if rep.Granite == nil {
			rep.Granite = &GraniteAnswers{}
		}
		rep.Granite.SafeRead = r.AuxScores["safe_read"]
	}
	return rep
}

func seenOf(in permbroker.DecisionInput) Seen {
	return Seen{
		Argv: append([]string(nil), in.Argv...), Level: string(in.Level),
		Eligible: in.Eligible, Compound: in.Compound, HardAsk: in.HardAsk,
		User: in.UserText, Bot: in.BotDesc,
	}
}

// probe records the Decide call Evaluate makes. Later repeats use the
// last input from that call, which is the one the broker kept when
// need_info led to a second call.
type probe struct {
	decider permbroker.DecisionDecider
	mu      sync.Mutex
	reached bool
	input   permbroker.DecisionInput
	last    permbroker.DecisionResult
}

func (p *probe) Decide(ctx context.Context, in permbroker.DecisionInput) permbroker.DecisionResult {
	out := p.decider.Decide(ctx, in)
	p.mu.Lock()
	p.reached = true
	p.input = cloneInput(in)
	p.last = out
	p.mu.Unlock()
	return out
}

// NeedInfoBudget forwards the cap when the decider reports one.
// An eval-only decider with no budget keeps the broker default.
func (p *probe) NeedInfoBudget() int {
	if p == nil || p.decider == nil {
		return 0
	}
	b, ok := p.decider.(interface{ NeedInfoBudget() int })
	if !ok {
		return 0
	}
	return b.NeedInfoBudget()
}

func (p *probe) snapshot() (bool, permbroker.DecisionInput, permbroker.DecisionResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reached, p.input, p.last
}

func cloneInput(in permbroker.DecisionInput) permbroker.DecisionInput {
	in.Argv = append([]string(nil), in.Argv...)
	in.Paths = append([]string(nil), in.Paths...)
	if len(in.Parts) > 0 {
		parts := make([]permbroker.DecisionPart, len(in.Parts))
		for i, part := range in.Parts {
			part.Argv = append([]string(nil), part.Argv...)
			parts[i] = part
		}
		in.Parts = parts
	}
	if len(in.Files) > 0 {
		files := make([]permbroker.DecisionFile, len(in.Files))
		copy(files, in.Files)
		in.Files = files
	}
	return in
}
