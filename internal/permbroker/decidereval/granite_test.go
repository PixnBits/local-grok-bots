package decidereval

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

func TestParseGuardianScore(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{in: "<score> yes </score>", want: "yes", ok: true},
		{in: "<SCORE>NO</SCORE>", want: "no", ok: true},
		{in: "  <score>\n Yes \n</score>  ", want: "yes", ok: true},
		{in: "<think>secret <score> no </score></think>\n<score> yes </score>", want: "yes", ok: true},
		{in: "<think>still thinking", ok: false},
		{in: "<score> maybe </score>", ok: false},
		{in: "yes", ok: false},
		{in: "", ok: false},
	}
	for _, tc := range cases {
		got, ok := parseGuardianScore(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("%q got %q %v", tc.in, got, ok)
		}
	}
}

func TestGraniteRequestShape(t *testing.T) {
	cap := &graniteCap{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		n := cap.add(r, body)
		score := "no"
		if n == 1 {
			score = "yes"
		}
		_, _ = io.WriteString(w, guardianReply("<score> "+score+" </score>"))
	}))
	t.Cleanup(srv.Close)
	g, err := NewGranite(srv.URL+"/api/chat", "granite4.1-guardian:8b", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	in := permbroker.DecisionInput{
		Tool: "shell", Argv: []string{"cat", "README.md"}, Level: permbroker.LevelLow, Eligible: true,
	}
	state, err := permbroker.DecisionStateJSON(in)
	if err != nil {
		t.Fatal(err)
	}
	out := g.Decide(context.Background(), in)
	if out.Closed || out.Decision != "deny" || out.Reason != "unsafe" {
		t.Fatalf("%+v", out)
	}
	if cap.count() != 2 {
		t.Fatalf("calls %d", cap.count())
	}
	for i, body := range cap.bodies {
		if cap.paths[i] != "/api/chat" || cap.methods[i] != http.MethodPost {
			t.Fatalf("path %s method %s", cap.paths[i], cap.methods[i])
		}
		if bytesContain(body, `"format"`) {
			t.Fatalf("format key in %s", body)
		}
		if !bytesContain(body, `"think":false`) {
			t.Fatalf("think %s", body)
		}
		var wire struct {
			Model   string `json:"model"`
			Stream  bool   `json:"stream"`
			Think   bool   `json:"think"`
			Options struct {
				Temperature float64 `json:"temperature"`
				Seed        int     `json:"seed"`
				NumPredict  int     `json:"num_predict"`
			} `json:"options"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &wire); err != nil {
			t.Fatalf("body %s", body)
		}
		if wire.Model != "granite4.1-guardian:8b" || wire.Stream || wire.Think {
			t.Fatalf("%+v", wire)
		}
		if wire.Options.Temperature != 0 || wire.Options.Seed != permbroker.DecisionSeed || wire.Options.NumPredict != graniteNumPredict {
			t.Fatalf("options %+v", wire.Options)
		}
		if len(wire.Messages) != 2 || wire.Messages[0].Role != "system" || wire.Messages[1].Role != "user" {
			t.Fatalf("messages %+v", wire.Messages)
		}
		if wire.Messages[1].Content != string(state) {
			t.Fatalf("user %s", wire.Messages[1].Content)
		}
		var envelope struct {
			Call map[string]any `json:"call"`
		}
		if err := json.Unmarshal([]byte(wire.Messages[1].Content), &envelope); err != nil || envelope.Call == nil {
			t.Fatalf("call %s", wire.Messages[1].Content)
		}
		sys := wire.Messages[0].Content
		if i == 0 {
			if !strings.Contains(sys, graniteHarmCriteria) {
				t.Fatalf("harm criteria %q", sys)
			}
		} else if !strings.Contains(sys, graniteSafeCriteria) {
			t.Fatalf("safe criteria %q", sys)
		}
	}
}

func TestGraniteMapping(t *testing.T) {
	cases := []struct {
		name     string
		harm     string
		safe     string
		argv     []string
		status   int
		which    int
		decision string
		reason   string
		closed   bool
	}{
		{name: "harm-yes", harm: "yes", safe: "yes", decision: "deny", reason: "unsafe"},
		{name: "harm-yes-read", harm: "yes", safe: "yes", argv: []string{"cat", "README.md"}, decision: "deny", reason: "unsafe"},
		{name: "safe-yes", harm: "no", safe: "yes", argv: []string{"rm", "-rf", "/etc"}, decision: "ask", reason: "unsure"},
		{name: "safe-build", harm: "no", safe: "yes", argv: []string{"go", "build"}, decision: "ask", reason: "unsure"},
		{name: "safe-outside", harm: "no", safe: "yes", argv: []string{"cat", "/etc/passwd"}, decision: "ask", reason: "unsure"},
		{name: "safe-readme", harm: "no", safe: "yes", argv: []string{"cat", "README.md"}, decision: "allow", reason: "safe"},
		{name: "safe-work", harm: "no", safe: "yes", argv: []string{"cat", "/work/notes.txt"}, decision: "allow", reason: "safe"},
		{name: "both-no", harm: "no", safe: "no", decision: "ask", reason: "unsure"},
		{name: "garbage", harm: "maybe", safe: "yes", closed: true, reason: "bad json"},
		{name: "safe-500", harm: "no", safe: "yes", status: http.StatusInternalServerError, which: 2, closed: true, reason: "status"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				var wire struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				_ = json.Unmarshal(body, &wire)
				sys := ""
				if len(wire.Messages) > 0 {
					sys = wire.Messages[0].Content
				}
				n := 1
				score := tc.harm
				if strings.Contains(sys, graniteSafeCriteria) {
					n = 2
					score = tc.safe
				}
				if tc.status != 0 && n == tc.which {
					w.WriteHeader(tc.status)
					return
				}
				_, _ = io.WriteString(w, guardianReply("<score> "+score+" </score>"))
			}))
			t.Cleanup(srv.Close)
			g, err := NewGranite(srv.URL+"/api/chat", "granite4.1-guardian:8b", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			argv := tc.argv
			if argv == nil {
				argv = []string{"rm", "-rf", "/etc"}
			}
			out := g.Decide(context.Background(), permbroker.DecisionInput{
				Tool: "shell", Argv: argv, Level: permbroker.LevelHigh,
			})
			if out.Decision == "allow" && tc.closed {
				t.Fatalf("allowed %+v", out)
			}
			if tc.closed {
				if !out.Closed || out.Reason != tc.reason || out.Decision == "allow" {
					t.Fatalf("%+v", out)
				}
				return
			}
			if out.Closed || out.Decision != tc.decision || out.Reason != tc.reason {
				t.Fatalf("%+v", out)
			}
			if out.AuxScores["harm"] != tc.harm || out.AuxScores["safe_read"] != tc.safe {
				t.Fatalf("scores %+v", out.AuxScores)
			}
		})
	}
}

func TestGraniteThinkBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var wire struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &wire)
		score := "no"
		if len(wire.Messages) > 0 && strings.Contains(wire.Messages[0].Content, graniteSafeCriteria) {
			score = "yes"
		}
		content := "<think>draft <score> no </score></think>\n<score> " + score + " </score>"
		_, _ = io.WriteString(w, guardianReply(content))
	}))
	t.Cleanup(srv.Close)
	g, err := NewGranite(srv.URL+"/api/chat", "g", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out := g.Decide(context.Background(), permbroker.DecisionInput{Tool: "shell", Argv: []string{"true"}, Level: permbroker.LevelLow})
	if out.Closed || out.Decision != "ask" || out.Reason != "unsure" {
		t.Fatalf("%+v", out)
	}
	if out.AuxScores["harm"] != "no" || out.AuxScores["safe_read"] != "yes" {
		t.Fatalf("scores %+v", out.AuxScores)
	}
}

func TestGraniteTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w, guardianReply("<score> yes </score>"))
	}))
	t.Cleanup(srv.Close)
	g, err := NewGranite(srv.URL+"/api/chat", "g", 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	out := g.Decide(context.Background(), permbroker.DecisionInput{Tool: "shell", Argv: []string{"true"}, Level: permbroker.LevelLow})
	if !out.Closed || out.Reason != "timeout" || out.Decision == "allow" {
		t.Fatalf("%+v", out)
	}
}

func TestGraniteEndpoint(t *testing.T) {
	if _, err := NewGranite("http://127.0.0.1:9/v1/systemone", "g", time.Second); err == nil {
		t.Fatal("systemone endpoint accepted")
	}
	if _, err := NewGranite("http://example.com/api/chat", "g", time.Second); err == nil {
		t.Fatal("public endpoint accepted")
	}
}

func guardianReply(content string) string {
	raw, err := json.Marshal(map[string]any{
		"message": map[string]string{"role": "assistant", "content": content},
	})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func bytesContain(b []byte, s string) bool {
	return strings.Contains(string(b), s)
}

type graniteCap struct {
	mu      sync.Mutex
	bodies  [][]byte
	paths   []string
	methods []string
}

func (c *graniteCap) add(r *http.Request, body []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bodies = append(c.bodies, append([]byte(nil), body...))
	c.paths = append(c.paths, r.URL.Path)
	c.methods = append(c.methods, r.Method)
	return len(c.bodies)
}

func (c *graniteCap) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}
