package policy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

func TestDecisionModelConfig(t *testing.T) {
	path := writePolicyFile(t, "policy.toml", `
[backend]
backend = "ollama"
[cli.permission]
broker = "hook"
`)
	p, err := Load(Options{Path: path})
	if err != nil || p.DecisionEnabled || p.DecisionEndpoint != "" || p.DecisionMayAllow || p.DecisionModel != "" {
		t.Fatalf("default err=%v enabled=%v endpoint=%q may=%v", err, p.DecisionEnabled, p.DecisionEndpoint, p.DecisionMayAllow)
	}

	path = writePolicyFile(t, "public.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = false
endpoint = "http://example.com/decide"
`)
	if _, err := Load(Options{Path: path}); !errors.Is(err, permbroker.ErrDecisionEndpoint) {
		t.Fatalf("public endpoint %v", err)
	}

	path = writePolicyFile(t, "on.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://127.0.0.1:11434/api/chat"
model = "small"
model_may_allow = true
`)
	p, err = Load(Options{Path: path})
	if err != nil || !p.DecisionEnabled || p.DecisionEndpoint != "http://127.0.0.1:11434/api/chat" || p.DecisionModel != "small" || p.DecisionTimeout != permbroker.DecisionDefaultTimeout || p.DecisionMayAllow {
		t.Fatalf("err=%v enabled=%v endpoint=%q model=%q timeout=%s may=%v warnings=%v", err, p.DecisionEnabled, p.DecisionEndpoint, p.DecisionModel, p.DecisionTimeout, p.DecisionMayAllow, p.Warnings)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "model_may_allow") {
		t.Fatalf("warnings %v", p.Warnings)
	}

	path = writePolicyFile(t, "timeout.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://127.0.0.1:9/decide"
timeout = "1s"
`)
	p, err = Load(Options{Path: path})
	if err != nil || p.DecisionTimeout != time.Second || p.DecisionMayAllow {
		t.Fatalf("err=%v timeout=%s may=%v", err, p.DecisionTimeout, p.DecisionMayAllow)
	}

	path = writePolicyFile(t, "empty.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
`)
	if _, err := Load(Options{Path: path}); !errors.Is(err, permbroker.ErrDecisionEndpoint) {
		t.Fatalf("empty endpoint %v", err)
	}

	path = writePolicyFile(t, "lan.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://192.168.0.2/decide"
`)
	if _, err := Load(Options{Path: path}); !errors.Is(err, permbroker.ErrDecisionEndpoint) {
		t.Fatalf("lan %v", err)
	}

	path = writePolicyFile(t, "bad-timeout.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://127.0.0.1:9/decide"
timeout = "soon"
`)
	p, err = Load(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if p.CLIPermitted || !strings.Contains(strings.Join(p.Warnings, "\n"), "cli.permission.decision_model.timeout must be a positive duration") {
		t.Fatalf("permitted=%v warnings=%v", p.CLIPermitted, p.Warnings)
	}

	local := writePolicyFile(t, "local.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://127.0.0.1:11434/api/chat"
model = "small"
timeout = "2s"
`)
	managed := writePolicyFile(t, "managed.toml", `
[cli.permission.decision_model]
model_may_allow = true
`)
	p, err = Load(Options{Path: local, ManagedPath: managed})
	if err != nil || !p.DecisionEnabled || !p.DecisionMayAllow || p.DecisionEndpoint != "http://127.0.0.1:11434/api/chat" || p.DecisionModel != "small" || p.DecisionTimeout != 2*time.Second {
		t.Fatalf("err=%v enabled=%v may=%v endpoint=%q model=%q timeout=%s warnings=%v", err, p.DecisionEnabled, p.DecisionMayAllow, p.DecisionEndpoint, p.DecisionModel, p.DecisionTimeout, p.Warnings)
	}
}

func TestDecisionModelOptionConfig(t *testing.T) {
	base := `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://127.0.0.1:9/decide"
`
	bad := []string{
		base + "num_ctx = 0\n",
		base + "num_ctx = 262144\n",
		base + "temperature = -1\n",
		base + "num_predict = 0\n",
		base + "num_predict = 49\n",
		base + "keep_alive = \"forever\"\n",
		base + "keep_alive = \"-1s\"\n",
		base + "timeout_cap = \"nope\"\n",
		base + "timeout_cap = \"0s\"\n",
	}
	for _, body := range bad {
		path := writePolicyFile(t, "bad.toml", body)
		_, err := Load(Options{Path: path})
		if !errors.Is(err, permbroker.ErrDecisionConfig) {
			t.Fatalf("body %s err %v", body, err)
		}
	}

	local := writePolicyFile(t, "local.toml", base+`
timeout = "1h"
num_ctx = 2048
temperature = 0
num_predict = 16
keep_alive = "5m"
timeout_cap = "800ms"
`)
	p, err := Load(Options{Path: local})
	if err != nil || p.DecisionTimeout != permbroker.DecisionMaxTimeout {
		t.Fatalf("local err=%v timeout=%s warnings=%v", err, p.DecisionTimeout, p.Warnings)
	}
	opts, err := p.EffectiveDecisionOptions()
	if permbroker.DecisionDefaultNumPredict != 16 {
		t.Fatalf("default num_predict %d", permbroker.DecisionDefaultNumPredict)
	}
	if err != nil || opts.NumCtx != permbroker.DecisionDefaultNumCtx || opts.NumPredict != 16 || opts.Temperature != 0 || opts.KeepAlive != permbroker.DecisionDefaultKeepAlive {
		t.Fatalf("opts %+v err %v", opts, err)
	}
	warns := strings.Join(p.Warnings, "\n")
	for _, key := range []string{"num_ctx", "temperature", "num_predict", "keep_alive", "timeout_cap"} {
		if !strings.Contains(warns, key) {
			t.Fatalf("missing %s in %v", key, p.Warnings)
		}
	}

	managed := writePolicyFile(t, "managed.toml", `
[cli.permission.decision_model]
num_ctx = 2048
temperature = 0
num_predict = 16
keep_alive = -1
timeout_cap = "800ms"
`)
	p, err = Load(Options{Path: local, ManagedPath: managed})
	if err != nil || p.DecisionTimeout != 800*time.Millisecond {
		t.Fatalf("cap err=%v timeout=%s", err, p.DecisionTimeout)
	}
	opts, err = p.EffectiveDecisionOptions()
	if err != nil || opts.NumCtx != 2048 || opts.Temperature != 0 || opts.NumPredict != 16 || opts.KeepAlive != int64(-1) {
		t.Fatalf("managed %+v err %v", opts, err)
	}
	highCap := writePolicyFile(t, "high-cap.toml", `
[cli.permission.decision_model]
timeout_cap = "30s"
`)
	p, err = Load(Options{Path: local, ManagedPath: highCap})
	if err != nil || p.DecisionTimeout != permbroker.DecisionMaxTimeout {
		t.Fatalf("hard max err=%v timeout=%s", err, p.DecisionTimeout)
	}

	huge := writePolicyFile(t, "huge.toml", `
[cli.permission.decision_model]
num_ctx = 9000
`)
	if _, err := Load(Options{Path: local, ManagedPath: huge}); !errors.Is(err, permbroker.ErrDecisionConfig) {
		t.Fatalf("huge %v", err)
	}

	public := writePolicyFile(t, "public.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://example.com/decide"
num_ctx = 4096
`)
	if _, err := Load(Options{Path: public}); !errors.Is(err, permbroker.ErrDecisionEndpoint) {
		t.Fatalf("public %v", err)
	}
}
