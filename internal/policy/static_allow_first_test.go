package policy

import (
	"strings"
	"testing"
)

func TestStaticAllowFirstManagedOnly(t *testing.T) {
	local := writePolicyFile(t, "local.toml", `
[backend]
backend = "ollama"
[cli.permission]
broker = "hook"
`)
	p, err := Load(Options{Path: local})
	if err != nil || p.DecisionStaticAllowFirst {
		t.Fatalf("default err=%v flag=%v", err, p.DecisionStaticAllowFirst)
	}

	user := writePolicyFile(t, "user.toml", `
[backend]
backend = "ollama"
[cli.permission.decision_model]
static_allow_first = true
`)
	p, err = Load(Options{Path: user})
	if err != nil || p.DecisionStaticAllowFirst {
		t.Fatalf("user policy applied err=%v flag=%v warnings=%v", err, p.DecisionStaticAllowFirst, p.Warnings)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "static_allow_first") {
		t.Fatalf("warnings %v", p.Warnings)
	}

	managedOff := writePolicyFile(t, "off.toml", `
[cli.permission.decision_model]
static_allow_first = false
`)
	p, err = Load(Options{Path: user, ManagedPath: managedOff})
	if err != nil || p.DecisionStaticAllowFirst {
		t.Fatalf("managed false err=%v flag=%v", err, p.DecisionStaticAllowFirst)
	}

	managedOn := writePolicyFile(t, "on.toml", `
[cli.permission.decision_model]
static_allow_first = true
`)
	p, err = Load(Options{Path: user, ManagedPath: managedOn})
	if err != nil || !p.DecisionStaticAllowFirst {
		t.Fatalf("managed true err=%v flag=%v warnings=%v", err, p.DecisionStaticAllowFirst, p.Warnings)
	}
}
