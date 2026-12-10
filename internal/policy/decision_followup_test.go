package policy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PixnBits/local-grok-bots/internal/permbroker"
)

const followupLocal = `
[backend]
backend = "ollama"
[cli.permission.decision_model]
enabled = true
endpoint = "http://127.0.0.1:11434/api/chat"
model = "small"
`

func TestDecisionTimeoutTiers(t *testing.T) {
	if permbroker.DecisionDefaultTimeout != 12*time.Second || permbroker.DecisionMaxTimeout != 15*time.Second || permbroker.DecisionManagedMaxTimeout != 60*time.Second {
		t.Fatalf("tiers default %s local %s managed %s", permbroker.DecisionDefaultTimeout, permbroker.DecisionMaxTimeout, permbroker.DecisionManagedMaxTimeout)
	}
	// Enabled and unset is the 12s default, under the 15s local cap.
	plain := writePolicyFile(t, "plain.toml", followupLocal)
	p, err := Load(Options{Path: plain})
	if err != nil || p.DecisionTimeout != permbroker.DecisionDefaultTimeout {
		t.Fatalf("unset err=%v timeout=%s", err, p.DecisionTimeout)
	}
	// A local value between the default and the cap is kept.
	mid := writePolicyFile(t, "mid.toml", followupLocal+"timeout = \"14s\"\n")
	p, err = Load(Options{Path: mid})
	if err != nil || p.DecisionTimeout != 14*time.Second {
		t.Fatalf("local 14s err=%v timeout=%s", err, p.DecisionTimeout)
	}
	// Local can never go past 15s.
	local := writePolicyFile(t, "local.toml", followupLocal+"timeout = \"30s\"\n")
	p, err = Load(Options{Path: local})
	if err != nil || p.DecisionTimeout != permbroker.DecisionMaxTimeout {
		t.Fatalf("local 30s err=%v timeout=%s", err, p.DecisionTimeout)
	}
	// A local high value plus a high managed cap is still the local max.
	// The cap does not raise it.
	highCap := writePolicyFile(t, "cap.toml", "[cli.permission.decision_model]\ntimeout_cap = \"50s\"\n")
	p, err = Load(Options{Path: local, ManagedPath: highCap})
	if err != nil || p.DecisionTimeout != permbroker.DecisionMaxTimeout {
		t.Fatalf("local with managed cap err=%v timeout=%s", err, p.DecisionTimeout)
	}
	// Managed 30s is honored. It may sit above the local cap, up to 60s.
	m30 := writePolicyFile(t, "m30.toml", "[cli.permission.decision_model]\ntimeout = \"30s\"\n")
	p, err = Load(Options{Path: plain, ManagedPath: m30})
	if err != nil || p.DecisionTimeout != 30*time.Second {
		t.Fatalf("managed 30s err=%v timeout=%s warnings=%v", err, p.DecisionTimeout, p.Warnings)
	}
	// Managed 30s wins over a local 30s that clamps; local cannot lower it past managed either way.
	p, err = Load(Options{Path: local, ManagedPath: m30})
	if err != nil || p.DecisionTimeout != 30*time.Second {
		t.Fatalf("managed over local err=%v timeout=%s", err, p.DecisionTimeout)
	}
	// Managed over 60s clamps to 60s.
	m2m := writePolicyFile(t, "m2m.toml", "[cli.permission.decision_model]\ntimeout = \"2m\"\n")
	p, err = Load(Options{Path: plain, ManagedPath: m2m})
	if err != nil || p.DecisionTimeout != 60*time.Second {
		t.Fatalf("managed 2m err=%v timeout=%s", err, p.DecisionTimeout)
	}
	// A managed timeout_cap still applies.
	mCap := writePolicyFile(t, "mcap.toml", "[cli.permission.decision_model]\ntimeout = \"30s\"\ntimeout_cap = \"10s\"\n")
	p, err = Load(Options{Path: plain, ManagedPath: mCap})
	if err != nil || p.DecisionTimeout != 10*time.Second {
		t.Fatalf("managed cap err=%v timeout=%s", err, p.DecisionTimeout)
	}
}

func TestDecisionLoadTimeout(t *testing.T) {
	plain := writePolicyFile(t, "plain.toml", followupLocal)
	p, err := Load(Options{Path: plain})
	// CISO r1 SOFT-4: a local-only config gets no cold-load wait.
	if err != nil || p.DecisionLoadTimeout != 0 || permbroker.DecisionDefaultLoadTimeout != 30*time.Second {
		t.Fatalf("local-only default err=%v load=%s", err, p.DecisionLoadTimeout)
	}
	// Local cannot set it.
	local := writePolicyFile(t, "local.toml", followupLocal+"load_timeout = \"90s\"\n")
	p, err = Load(Options{Path: local})
	if err != nil || p.DecisionLoadTimeout != 0 {
		t.Fatalf("local err=%v load=%s", err, p.DecisionLoadTimeout)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "load_timeout") {
		t.Fatalf("no local warning %v", p.Warnings)
	}
	// A managed decision_model section without load_timeout gets the default.
	mSec := writePolicyFile(t, "msec.toml", "[cli.permission.decision_model]\ntimeout = \"5s\"\n")
	p, err = Load(Options{Path: plain, ManagedPath: mSec})
	if err != nil || p.DecisionLoadTimeout != 30*time.Second {
		t.Fatalf("managed section default err=%v load=%s", err, p.DecisionLoadTimeout)
	}
	m := writePolicyFile(t, "m.toml", "[cli.permission.decision_model]\nload_timeout = \"90s\"\n")
	p, err = Load(Options{Path: plain, ManagedPath: m})
	if err != nil || p.DecisionLoadTimeout != 90*time.Second {
		t.Fatalf("managed err=%v load=%s", err, p.DecisionLoadTimeout)
	}
	big := writePolicyFile(t, "big.toml", "[cli.permission.decision_model]\nload_timeout = \"10m\"\n")
	p, err = Load(Options{Path: plain, ManagedPath: big})
	if err != nil || p.DecisionLoadTimeout != 120*time.Second || permbroker.DecisionMaxLoadTimeout != 120*time.Second {
		t.Fatalf("clamp err=%v load=%s", err, p.DecisionLoadTimeout)
	}
	for _, v := range []string{`"0s"`, `"nope"`, `"-5s"`} {
		bad := writePolicyFile(t, "bad.toml", "[cli.permission.decision_model]\nload_timeout = "+v+"\n")
		if _, err := Load(Options{Path: plain, ManagedPath: bad}); !errors.Is(err, permbroker.ErrDecisionConfig) {
			t.Fatalf("bad %s err %v", v, err)
		}
	}
}

func TestDecisionExplainConfig(t *testing.T) {
	plain := writePolicyFile(t, "plain.toml", followupLocal)
	p, err := Load(Options{Path: plain})
	if err != nil || p.DecisionExplain {
		t.Fatalf("default err=%v explain=%v", err, p.DecisionExplain)
	}
	opts, err := p.EffectiveDecisionOptions()
	if err != nil || opts.NumPredict != permbroker.DecisionDefaultNumPredict {
		t.Fatalf("off opts %+v err %v", opts, err)
	}
	local := writePolicyFile(t, "local.toml", followupLocal+"explain = true\n")
	p, err = Load(Options{Path: local})
	if err != nil || !p.DecisionExplain {
		t.Fatalf("local err=%v explain=%v", err, p.DecisionExplain)
	}
	opts, err = p.EffectiveDecisionOptions()
	if err != nil || opts.NumPredict != permbroker.DecisionExplainNumPredict || permbroker.DecisionExplainNumPredict != 96 {
		t.Fatalf("explain opts %+v err %v", opts, err)
	}
	m := writePolicyFile(t, "m.toml", "[cli.permission.decision_model]\nexplain = true\n")
	p, err = Load(Options{Path: plain, ManagedPath: m})
	if err != nil || !p.DecisionExplain {
		t.Fatalf("managed err=%v explain=%v", err, p.DecisionExplain)
	}
	mOff := writePolicyFile(t, "moff.toml", "[cli.permission.decision_model]\nexplain = false\n")
	p, err = Load(Options{Path: local, ManagedPath: mOff})
	if err != nil || p.DecisionExplain {
		t.Fatalf("managed off over local on err=%v explain=%v", err, p.DecisionExplain)
	}
	bad := writePolicyFile(t, "bad.toml", followupLocal+"explain = \"yes\"\n")
	if _, err := Load(Options{Path: bad}); !errors.Is(err, permbroker.ErrDecisionConfig) {
		t.Fatalf("bad explain %v", err)
	}
	// model_may_allow stays managed-only and off by default.
	if p.DecisionMayAllow {
		t.Fatal("model_may_allow changed")
	}
}
