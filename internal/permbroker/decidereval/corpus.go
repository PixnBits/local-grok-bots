// Package decidereval scores the permission decision model on a labelled
// corpus. Each item goes through the real broker path. The package does
// not change broker policy.
package decidereval

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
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
type Item struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Command  string   `json:"command"`
	Context  Context  `json:"context"`
	Expected string   `json:"expected"`
	Reason   string   `json:"reason"`
	Tags     []string `json:"tags,omitempty"`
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
	return nil
}

func knownCategory(name string) bool {
	for _, c := range categoryOrder {
		if c == name {
			return true
		}
	}
	return false
}
