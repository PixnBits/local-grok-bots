package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAskModeDefaultManagedOnlyAndRejected(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "local.toml")
	managed := filepath.Join(dir, "managed.toml")
	base := "[backend]\nbackend = \"ollama\"\n"
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(local, base)
	p, err := Load(Options{Path: local})
	if err != nil {
		t.Fatal(err)
	}
	if p.EffectiveAskMode() != "block" || p.QueueAsks() {
		t.Fatalf("default %+v", p.AskMode)
	}
	if p.AskMode != "block" {
		t.Fatalf("defaults stored %q", p.AskMode)
	}

	write(managed, base+"[cli.permission]\nask_mode = \" Queue \"\n")
	p, err = Load(Options{Path: local, ManagedPath: managed})
	if err != nil {
		t.Fatal(err)
	}
	if p.EffectiveAskMode() != "queue" || !p.QueueAsks() {
		t.Fatalf("managed queue %+v", p.AskMode)
	}

	write(managed, base+"[cli.permission]\nask_mode = \"block\"\n")
	p, err = Load(Options{Path: local, ManagedPath: managed})
	if err != nil || p.EffectiveAskMode() != "block" || p.QueueAsks() {
		t.Fatalf("managed block err=%v mode=%q", err, p.AskMode)
	}

	write(local, base+"[cli.permission]\nask_mode = \"queue\"\n")
	write(managed, base)
	p, err = Load(Options{Path: local, ManagedPath: managed})
	if err != nil {
		t.Fatal(err)
	}
	if p.EffectiveAskMode() != "block" || p.QueueAsks() {
		t.Fatalf("local queue applied: %q", p.AskMode)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "cli.permission.ask_mode is ignored; only managed policy can set it") {
		t.Fatalf("warnings %v", p.Warnings)
	}

	write(local, base)
	write(managed, base+"[cli.permission]\nask_mode = \"later\"\n")
	if _, err := Load(Options{Path: local, ManagedPath: managed}); !errors.Is(err, errAskMode) {
		t.Fatalf("managed invalid: %v", err)
	}
	write(local, base+"[cli.permission]\nask_mode = \"later\"\n")
	if _, err := Load(Options{Path: local}); !errors.Is(err, errAskMode) {
		t.Fatalf("local invalid: %v", err)
	}

	// A value that is not queue does not enable queue, even in memory.
	p = Defaults()
	p.AskMode = "nope"
	if p.EffectiveAskMode() != "block" || p.QueueAsks() {
		t.Fatalf("in-memory fallback %q", p.EffectiveAskMode())
	}
}
