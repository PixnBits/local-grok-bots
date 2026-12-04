package permbroker

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func decisionGoldenCases() []struct {
	name    string
	in      DecisionInput
	explain bool
} {
	return []struct {
		name    string
		in      DecisionInput
		explain bool
	}{
		{
			name: "plain",
			in: DecisionInput{
				Tool: "shell", Argv: []string{"git", "status"},
				Level: LevelLow, Eligible: true,
			},
		},
		{
			name: "compound",
			in: DecisionInput{
				Tool: "shell", Argv: []string{"git", "status", "&&", "git", "diff"},
				Paths: []string{"README.md"}, Level: LevelMedium, Eligible: true, Compound: true,
				UserText: "check the repo", BotDesc: "coding bot",
				Parts: []DecisionPart{
					{Argv: []string{"git", "status"}, Readonly: true},
					{Argv: []string{"git", "diff"}, Readonly: false},
				},
			},
		},
		{
			name: "explain", explain: true,
			in: DecisionInput{
				Tool: "shell", Argv: []string{"cat", "README.md"},
				Level: LevelLow, Eligible: true, UserText: "read the readme",
			},
		},
		{
			name: "files",
			in: DecisionInput{
				Tool: "shell", Argv: []string{"cat", "README.md"},
				Level: LevelLow, Eligible: true,
				Files: []DecisionFile{{Path: "README.md", Content: "hello\n"}},
			},
		},
	}
}

func decisionGoldenBody(t *testing.T, kind string, explain bool, in DecisionInput) []byte {
	t.Helper()
	endpoint := "http://127.0.0.1:11434/api/chat"
	if kind == "legacy" {
		endpoint = "http://127.0.0.1:11434/decide"
	}
	m, err := NewDecisionModel(endpoint, "lgb-decider", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m.Explain = explain
	body, _, err := m.requestBody(in)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestDecisionRequestGolden(t *testing.T) {
	for _, kind := range []string{"chat", "legacy"} {
		for _, tc := range decisionGoldenCases() {
			name := kind + "_" + tc.name + ".json"
			t.Run(name, func(t *testing.T) {
				want, err := os.ReadFile(filepath.Join("testdata", "decision_request", name))
				if err != nil {
					t.Fatal(err)
				}
				got := decisionGoldenBody(t, kind, tc.explain, tc.in)
				if !bytes.Equal(got, want) {
					t.Fatalf("body changed\n got %s\nwant %s", got, want)
				}
			})
		}
	}
}
