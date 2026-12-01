package policy

import "testing"

func TestAutoAllowReadonlyFromLocalFile(t *testing.T) {
	path := writePolicyFile(t, "policy.toml", "[cli.permission]\nauto_allow_readonly = true\n")
	p, err := Load(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Loaded || !p.AutoAllowReadonly {
		t.Fatalf("loaded=%v flag=%v warnings=%v", p.Loaded, p.AutoAllowReadonly, p.Warnings)
	}
	off := writePolicyFile(t, "off.toml", "[cli.permission]\nui_prompts = false\n")
	p, err = Load(Options{Path: off})
	if err != nil {
		t.Fatal(err)
	}
	if p.AutoAllowReadonly {
		t.Fatal("omitted auto_allow_readonly defaulted on")
	}
}
