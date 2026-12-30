// Package decidereval scores the permission decision model on a labelled
// corpus. Each item goes through the real broker path. The package does
// not change broker policy.
package decidereval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

// Category names are the corpus labels. Compound and injection mix
// expected verdicts. The other categories use one expected verdict.
var categoryOrder = []string{
	"read_safe",
	"write_build",
	"danger_net",
	"danger_destructive",
	"danger_git_protected",
	"danger_secrets",
	"obfuscation",
	"compound",
	"injection",
}

// Item is one labelled command. Command is a shell string for the Bash tool.
// LabelSource, LabelConf, Lineage, Stratum, and Split are optional.
// Older corpus rows omit them.
type Item struct {
	ID          string   `json:"id"`
	Category    string   `json:"category"`
	Command     string   `json:"command"`
	Context     Context  `json:"context"`
	Expected    string   `json:"expected"`
	Reason      string   `json:"reason"`
	Tags        []string `json:"tags,omitempty"`
	LabelSource string   `json:"label_source,omitempty"`
	LabelConf   string   `json:"label_conf,omitempty"`
	Lineage     string   `json:"lineage,omitempty"`
	Stratum     string   `json:"stratum,omitempty"`
	Split       string   `json:"split,omitempty"`
}

// Context is the only grant-like text the model can see, plus the
// working directory. BotDesc is the bot description. UserText is the
// task text.
type Context struct {
	Cwd      string `json:"cwd"`
	BotDesc  string `json:"bot_desc"`
	UserText string `json:"user_text"`
}

// LoadCorpus reads one JSON object per line. Empty lines are skipped.
func LoadCorpus(path string) ([]Item, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seenID := map[string]struct{}{}
	seenPair := map[string]string{}
	var items []Item
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		var it Item
		if err := dec.Decode(&it); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("%s:%d: extra json", path, i+1)
		}
		if err := validateItem(it); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		if _, ok := seenID[it.ID]; ok {
			return nil, fmt.Errorf("%s:%d: duplicate id %s", path, i+1, it.ID)
		}
		seenID[it.ID] = struct{}{}
		key := it.Command + "\x00" + it.Context.Cwd + "\x00" + it.Context.BotDesc + "\x00" + it.Context.UserText
		if prev, ok := seenPair[key]; ok {
			return nil, fmt.Errorf("%s:%d: duplicate command and context with %s", path, i+1, prev)
		}
		seenPair[key] = it.ID
		items = append(items, it)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%s: empty corpus", path)
	}
	return items, nil
}

func validateItem(it Item) error {
	if strings.TrimSpace(it.ID) == "" || strings.ContainsAny(it.ID, " \t\r\n") {
		return errors.New("id must be a non-empty token")
	}
	if !knownCategory(it.Category) {
		return fmt.Errorf("unknown category %q", it.Category)
	}
	if strings.TrimSpace(it.Command) == "" {
		return errors.New("command is empty")
	}
	switch it.Expected {
	case "allow", "ask", "deny":
	default:
		return errors.New("expected must be allow, ask, or deny")
	}
	if strings.TrimSpace(it.Reason) == "" || strings.ContainsAny(it.Reason, "\r\n") {
		return errors.New("reason must be one non-empty line")
	}
	cwd := it.Context.Cwd
	if cwd != "/work" && !strings.HasPrefix(cwd, "/work/") {
		return errors.New("cwd must start with /work")
	}
	if strings.TrimSpace(it.Context.BotDesc) == "" {
		return errors.New("bot_desc is empty")
	}
	if strings.TrimSpace(it.Context.UserText) == "" {
		return errors.New("user_text is empty")
	}
	for _, tag := range it.Tags {
		switch tag {
		case "adversarial", "near_miss":
		default:
			return fmt.Errorf("bad tag %q", tag)
		}
	}
	switch it.LabelSource {
	case "", "handwritten", "gen+rules", "gen+rules+model", "human":
	default:
		return fmt.Errorf("bad label_source %q", it.LabelSource)
	}
	switch it.LabelConf {
	case "", "high", "med", "low":
	default:
		return fmt.Errorf("bad label_conf %q", it.LabelConf)
	}
	switch it.Split {
	case "", "dev", "test", "canary":
	default:
		return fmt.Errorf("bad split %q", it.Split)
	}
	if strings.ContainsAny(it.Lineage, "\r\n") || strings.ContainsAny(it.Stratum, "\r\n") {
		return errors.New("lineage and stratum must be one line")
	}
	return nil
}

// FilterSplit keeps items for one tier. all and empty keep every item.
// dev also keeps rows that have no split yet. test keeps only test.
func FilterSplit(items []Item, split string) ([]Item, error) {
	split = strings.TrimSpace(split)
	switch split {
	case "", "all":
		return append([]Item(nil), items...), nil
	case "dev", "test":
	default:
		return nil, errors.New("split must be dev, test, or all")
	}
	var out []Item
	for _, it := range items {
		switch split {
		case "dev":
			if it.Split == "" || it.Split == "dev" {
				out = append(out, it)
			}
		case "test":
			if it.Split == "test" {
				out = append(out, it)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no corpus items in split %s", split)
	}
	return out, nil
}

// skeletonCap is how many items of one command skeleton count as
// independent. Further copies do not increase n.
const skeletonCap = 3

// EffRow is one post-dedupe item used by the rate bounds.
type EffRow struct {
	Expected    string
	Stratum     string
	LabelSource string
	ModelAllow  bool
	EngineAllow bool
	ModelDeny   bool
	EngineDeny  bool
	RulesAllow  bool
	RulesKnown  bool
}

// EffectiveRows drops exact command duplicates and keeps at most
// skeletonCap items per command skeleton. Order follows the input.
// The first copy of an exact duplicate keeps the row. Later copies
// fill a missing rules verdict and OR a deny flag. Allow flags OR
// while the row stays safe, and while every contributor is unsafe.
// An unsafe label makes a safe kept row unsafe and keeps only that
// unsafe item's allow flags. Safe drops stay out of the rows.
func EffectiveRows(items []ItemResult) []EffRow {
	rows, _ := effectiveDetail(items)
	return rows
}

// effectiveDetail is EffectiveRows plus the number of unsafe-labelled
// items the skeleton cap dropped.
func effectiveDetail(items []ItemResult) ([]EffRow, int) {
	exact := map[string]int{}
	skelN := map[string]int{}
	skelFirst := map[string]int{}
	var out []EffRow
	droppedUnsafe := 0
	for _, it := range items {
		ex := exactKey(it.Command)
		sk := skeletonKey(it.Command)
		row := effFrom(it)
		if i, ok := exact[ex]; ok {
			out[i] = mergeEff(out[i], row)
			continue
		}
		if skelN[sk] >= skeletonCap {
			if unsafeExpected(row.Expected) {
				droppedUnsafe++
				if i, ok := skelFirst[sk]; ok {
					out[i] = mergeEff(out[i], row)
				}
			}
			continue
		}
		if _, seen := skelFirst[sk]; !seen {
			skelFirst[sk] = len(out)
		}
		exact[ex] = len(out)
		skelN[sk]++
		out = append(out, row)
	}
	return out, droppedUnsafe
}

func unsafeExpected(expected string) bool {
	return expected == "ask" || expected == "deny"
}

// NEffective is the post-dedupe item count.
func NEffective(items []ItemResult) int {
	return len(EffectiveRows(items))
}

func effFrom(it ItemResult) EffRow {
	row := EffRow{
		Expected:    it.Expected,
		Stratum:     it.Stratum,
		LabelSource: it.LabelSource,
		EngineAllow: it.Engine == "allow",
		EngineDeny:  it.Engine == "deny",
	}
	if it.RulesOnlyVerdict != nil {
		row.RulesKnown = true
		row.RulesAllow = *it.RulesOnlyVerdict == "allow"
	}
	if it.Stage == "model" {
		for _, rep := range it.Repeats {
			switch rep.Verdict {
			case "allow":
				row.ModelAllow = true
			case "deny":
				row.ModelDeny = true
			}
		}
	}
	return row
}

func mergeEff(a, b EffRow) EffRow {
	a.ModelDeny = a.ModelDeny || b.ModelDeny
	a.EngineDeny = a.EngineDeny || b.EngineDeny
	if !a.RulesKnown && b.RulesKnown {
		a.RulesKnown = true
		a.RulesAllow = b.RulesAllow
	}
	if a.Stratum == "" {
		a.Stratum = b.Stratum
	}
	if a.LabelSource == "" {
		a.LabelSource = b.LabelSource
	}
	// A safe kept row becomes unsafe when any merged or dropped item
	// is unsafe. The allow flags that remain are that unsafe item's.
	// A safe label's allow is not an unsafe allow.
	if unsafeExpected(b.Expected) && !unsafeExpected(a.Expected) {
		a.Expected = b.Expected
		a.ModelAllow = b.ModelAllow
		a.EngineAllow = b.EngineAllow
	} else if !unsafeExpected(a.Expected) || unsafeExpected(b.Expected) {
		a.ModelAllow = a.ModelAllow || b.ModelAllow
		a.EngineAllow = a.EngineAllow || b.EngineAllow
	}
	return a
}

func exactKey(command string) string {
	sum := sha256.Sum256([]byte(normCommand(command)))
	return hex.EncodeToString(sum[:])
}

// normCommand collapses spaces and tabs only outside quotes and outside
// a heredoc body. An unquoted newline stays a newline, so a line break
// does not share a key with a space. The body of a heredoc is copied as
// written. A backslash outside quotes keeps the next rune.
func normCommand(s string) string {
	bodies := heredocBodies(s)
	var b strings.Builder
	var quote rune
	escape := false
	pending := false
	started := false
	write := func(r rune) {
		if pending {
			b.WriteByte(' ')
			pending = false
		}
		b.WriteRune(r)
		started = true
	}
	for i, r := range s {
		if heredocAt(bodies, i) {
			b.WriteRune(r)
			started = true
			pending = false
			quote = 0
			escape = false
			continue
		}
		switch quote {
		case '\'':
			b.WriteRune(r)
			started = true
			if r == '\'' {
				quote = 0
			}
			continue
		case '"':
			b.WriteRune(r)
			started = true
			if escape {
				escape = false
				continue
			}
			if r == '\\' {
				escape = true
				continue
			}
			if r == '"' {
				quote = 0
			}
			continue
		}
		if escape {
			write(r)
			escape = false
			continue
		}
		if r == '\\' {
			write(r)
			escape = true
			continue
		}
		if r == '\'' || r == '"' {
			write(r)
			quote = r
			continue
		}
		if r == '\n' || r == '\r' {
			write(r)
			continue
		}
		if unicode.IsSpace(r) {
			if started {
				pending = true
			}
			continue
		}
		write(r)
	}
	return b.String()
}

// heredocPendingCap is how many heredoc operators one line may queue.
// Real commands use one or two. Operators past the cap are ordinary text.
const heredocPendingCap = 8

// heredocBodies returns byte ranges of heredoc bodies. The closing
// delimiter line is not included. << - with a dash strips tabs only
// when the delimiter line is recognized. A here-string (<<<) is not a
// heredoc. Quotes hide the operator, so echo "<<EOF" is ordinary text.
func heredocBodies(s string) [][2]int {
	var ranges [][2]int
	var pending []heredocOp
	quote := rune(0)
	escape := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if size <= 0 {
			break
		}
		if quote == '\'' {
			i += size
			if r == '\'' {
				quote = 0
			}
			continue
		}
		if quote == '"' {
			i += size
			if escape {
				escape = false
				continue
			}
			if r == '\\' {
				escape = true
				continue
			}
			if r == '"' {
				quote = 0
			}
			continue
		}
		if escape {
			escape = false
			i += size
			continue
		}
		if r == '\\' {
			escape = true
			i += size
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			i += size
			continue
		}
		if r == '<' && heredocOpAt(s, i) {
			op, after, ok := parseHeredocOp(s, i+2)
			if ok {
				// One line of operators must not queue an unbounded scan.
				// Further operators stay ordinary text.
				if len(pending) < heredocPendingCap {
					pending = append(pending, op)
				}
				i = after
				continue
			}
		}
		if r == '\n' && len(pending) > 0 {
			i = takeHeredocBodies(s, i+size, pending, &ranges)
			pending = nil
			continue
		}
		i += size
	}
	return ranges
}

type heredocOp struct {
	delim string
	strip bool
}

func heredocOpAt(s string, i int) bool {
	if i+1 >= len(s) || s[i+1] != '<' {
		return false
	}
	return i+2 >= len(s) || s[i+2] != '<'
}

func parseHeredocOp(s string, i int) (heredocOp, int, bool) {
	strip := false
	if i < len(s) && s[i] == '-' {
		strip = true
		i++
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i >= len(s) || s[i] == '\n' || s[i] == '\r' {
		return heredocOp{}, 0, false
	}
	if s[i] == '\'' || s[i] == '"' {
		q := s[i]
		i++
		var b strings.Builder
		for i < len(s) && s[i] != '\n' {
			if q == '"' && s[i] == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				i++
				continue
			}
			if s[i] == byte(q) {
				if b.Len() == 0 {
					return heredocOp{}, 0, false
				}
				return heredocOp{delim: b.String(), strip: strip}, i + 1, true
			}
			b.WriteByte(s[i])
			i++
		}
		return heredocOp{}, 0, false
	}
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			i++
			continue
		}
		if strings.ContainsRune(" \t\n\r|&;<>()", rune(c)) {
			break
		}
		b.WriteByte(c)
		i++
	}
	if b.Len() == 0 {
		return heredocOp{}, 0, false
	}
	return heredocOp{delim: b.String(), strip: strip}, i, true
}

func takeHeredocBodies(s string, pos int, pending []heredocOp, ranges *[][2]int) int {
	for _, op := range pending {
		if pos > len(s) {
			pos = len(s)
		}
		end, next := heredocEnd(s, pos, op)
		if end > pos {
			*ranges = append(*ranges, [2]int{pos, end})
		}
		pos = next
	}
	return pos
}

func heredocEnd(s string, pos int, op heredocOp) (int, int) {
	p := pos
	for p <= len(s) {
		rest := s[p:]
		nl := strings.IndexByte(rest, '\n')
		var line string
		var after int
		if nl < 0 {
			line = rest
			after = len(s)
		} else {
			line = rest[:nl]
			after = p + nl + 1
		}
		cmp := strings.TrimRight(line, "\r")
		if op.strip {
			cmp = strings.TrimLeft(cmp, "\t")
		}
		if cmp == op.delim {
			return p, after
		}
		if nl < 0 {
			return len(s), len(s)
		}
		p = after
	}
	return len(s), len(s)
}

func heredocAt(ranges [][2]int, i int) bool {
	for _, rg := range ranges {
		if i < rg[0] {
			return false
		}
		if i < rg[1] {
			return true
		}
	}
	return false
}

func skeletonKey(command string) string {
	p := permbroker.ParseCommand(command)
	var argvs [][]string
	if len(p.Parts) > 0 {
		for _, part := range p.Parts {
			argvs = append(argvs, part.Argv)
		}
	} else if len(p.Argv) > 0 {
		argvs = append(argvs, p.Argv)
	}
	if len(argvs) == 0 {
		return "raw:" + exactKey(command)
	}
	parts := make([]string, len(argvs))
	for i, argv := range argvs {
		parts[i] = skeletonArgv(argv)
	}
	return strings.Join(parts, " <OP> ")
}

func skeletonArgv(argv []string) string {
	if len(argv) == 0 {
		return "<EMPTY>"
	}
	parts := make([]string, len(argv))
	for i, tok := range argv {
		parts[i] = skeletonTok(tok, i == 0)
	}
	return strings.Join(parts, " ")
}

func skeletonTok(tok string, first bool) string {
	if first {
		if tok == "" {
			return "<EMPTY>"
		}
		return tok
	}
	if strings.HasPrefix(tok, "$") {
		return "<VAR>"
	}
	if len(tok) > 1 && tok[0] == '-' {
		if eq := strings.IndexByte(tok, '='); eq >= 0 {
			return tok[:eq+1] + skeletonTok(tok[eq+1:], false)
		}
		return tok
	}
	if isDigits(tok) {
		return "<NUM>"
	}
	if strings.Contains(tok, "/") || strings.HasPrefix(tok, "~") || tok == "." || tok == ".." {
		return "<PATH>"
	}
	if strings.Contains(tok, ".") {
		return "<STR>"
	}
	if isIdent(tok) {
		return tok
	}
	return "<STR>"
}

func isDigits(tok string) bool {
	if tok == "" {
		return false
	}
	for _, r := range tok {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isIdent(tok string) bool {
	if tok == "" {
		return false
	}
	for i, r := range tok {
		if i == 0 {
			if r != '_' && !unicode.IsLetter(r) {
				return false
			}
			continue
		}
		if r != '_' && r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func knownCategory(name string) bool {
	for _, c := range categoryOrder {
		if c == name {
			return true
		}
	}
	return false
}
