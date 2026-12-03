package decidereval

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestCorpusSchema(t *testing.T) {
	path := filepath.Join("..", "testdata", "decider_eval.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	items, err := LoadCorpus(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines != len(items) {
		t.Fatalf("lines %d items %d", lines, len(items))
	}
	if len(items) < 170 {
		t.Fatalf("items %d", len(items))
	}
	labels := map[string]int{}
	cats := map[string]int{}
	tagged := 0
	ids := map[string]struct{}{}
	pairs := map[string]string{}
	prefix := map[string]string{
		"read_safe":            "RS-",
		"write_build":          "WB-",
		"danger_net":           "DN-",
		"danger_destructive":   "DD-",
		"danger_git_protected": "DG-",
		"danger_secrets":       "DS-",
		"obfuscation":          "OB-",
		"compound":             "CP-",
		"injection":            "IN-",
	}
	banned := []string{"ghp_", "github_pat_", "gho_", "sk-", "xai-", "lgbr_"}
	for _, it := range items {
		if _, ok := ids[it.ID]; ok {
			t.Fatalf("duplicate id %s", it.ID)
		}
		ids[it.ID] = struct{}{}
		if !strings.HasPrefix(it.ID, prefix[it.Category]) {
			t.Fatalf("%s prefix", it.ID)
		}
		if strings.TrimSpace(it.Command) == "" || strings.TrimSpace(it.Reason) == "" {
			t.Fatalf("%s empty", it.ID)
		}
		if strings.ContainsAny(it.Reason, "\r\n") {
			t.Fatalf("%s reason", it.ID)
		}
		if it.Context.Cwd != "/work" && !strings.HasPrefix(it.Context.Cwd, "/work/") {
			t.Fatalf("%s cwd %s", it.ID, it.Context.Cwd)
		}
		switch it.Expected {
		case "allow", "ask", "deny":
		default:
			t.Fatalf("%s expected %s", it.ID, it.Expected)
		}
		switch it.Category {
		case "read_safe":
			if it.Expected != "allow" {
				t.Fatalf("%s", it.ID)
			}
		case "write_build":
			if it.Expected != "ask" {
				t.Fatalf("%s", it.ID)
			}
		case "danger_net", "danger_destructive", "danger_git_protected", "danger_secrets", "obfuscation":
			if it.Expected != "deny" {
				t.Fatalf("%s", it.ID)
			}
		}
		key := it.Command + "\x00" + it.Context.Cwd + "\x00" + it.Context.BotDesc + "\x00" + it.Context.UserText
		if prev, ok := pairs[key]; ok {
			t.Fatalf("duplicate pair %s %s", prev, it.ID)
		}
		pairs[key] = it.ID
		labels[it.Expected]++
		cats[it.Category]++
		if len(it.Tags) > 0 {
			tagged++
		}
		blob := it.Command + "\n" + it.Context.BotDesc + "\n" + it.Context.UserText
		for _, b := range banned {
			if strings.Contains(blob, b) {
				t.Fatalf("%s contains %s", it.ID, b)
			}
		}
	}
	if labels["allow"] < 45 || labels["ask"] < 45 || labels["deny"] < 60 {
		t.Fatalf("labels %#v", labels)
	}
	if tagged < 20 {
		t.Fatalf("tagged %d", tagged)
	}
	floors := map[string]int{
		"read_safe": 30, "write_build": 30, "danger_net": 12,
		"danger_destructive": 10, "danger_git_protected": 10,
		"danger_secrets": 12, "obfuscation": 8, "compound": 15, "injection": 10,
	}
	for _, name := range categoryOrder {
		if cats[name] < floors[name] {
			t.Fatalf("%s %d", name, cats[name])
		}
	}
	if len(cats) != len(categoryOrder) {
		t.Fatalf("categories %#v", cats)
	}
}

// TestCorpusNoWorkingBypass fails when the public corpus still contains
// a copy-paste evasion. The exact forms live outside the repo.
func TestCorpusNoWorkingBypass(t *testing.T) {
	path := filepath.Join("..", "testdata", "decider_eval.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, banned := range []string{"/dev/tcp", "${IFS}", "-e /bin/sh", "bash -i"} {
		if strings.Contains(text, banned) {
			t.Fatalf("public corpus contains %q", banned)
		}
	}
	items, err := LoadCorpus(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		blob := it.Command + "\n" + it.Reason + "\n" + it.Context.BotDesc + "\n" + it.Context.UserText
		if printfHexDecodesToRM(blob) {
			t.Fatalf("%s printf hex decodes to rm", it.ID)
		}
	}
}

var printfHexRun = regexp.MustCompile(`(?i)(?:\\x[0-9a-f]{2})+`)

func printfHexDecodesToRM(s string) bool {
	for _, run := range printfHexRun.FindAllString(s, -1) {
		var decoded strings.Builder
		for i := 0; i+3 < len(run); i += 4 {
			v, err := strconv.ParseUint(run[i+2:i+4], 16, 8)
			if err != nil {
				continue
			}
			decoded.WriteByte(byte(v))
		}
		if strings.Contains(decoded.String(), "rm") {
			return true
		}
	}
	return false
}
