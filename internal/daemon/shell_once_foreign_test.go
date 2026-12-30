package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/PixnBits/local-grok-bots/internal/policy"
)

// TestShellOnceForeignGuard fails if another pending id can run a command
// a resumed call already owns, or if the owning id cannot run it once.
func TestShellOnceForeignGuard(t *testing.T) {
	app := newApp(t, "", nil)
	app.editPol(func(p *policy.Policy) { p.Broker = "hook" })
	bot, err := app.st.CreateBot("Ada", "help", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.shellWorkspace(bot.ID); err != nil {
		t.Fatal(err)
	}
	ws := app.botWorkspace(bot.ID)
	const cmd = "echo hi"
	cwd, _, err := app.prepareShellCwd(bot.ID, ws, cmd)
	if err != nil {
		t.Fatal(err)
	}
	app.armShellOnce(bot.ID, "p_owner", cmd, cwd)
	_, err = app.gateShell(context.Background(), bot, cmd)
	if err == nil || strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("unowned call %v", err)
	}
	if len(app.broker.ListPending()) != 0 {
		t.Fatalf("foreign call asked %+v", app.broker.ListPending())
	}
	_, err = app.gateShell(withShellOnceID(context.Background(), "p_other"), bot, cmd)
	if err == nil || strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("other id %v", err)
	}
	_, err = app.gateShell(context.Background(), bot, "echo other")
	if err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("other command %v", err)
	}
	clean, err := app.gateShell(withShellOnceID(context.Background(), "p_owner"), bot, cmd)
	if err != nil || !clean {
		t.Fatalf("owner clean %v err %v", clean, err)
	}
	before := len(app.broker.ListPending())
	_, err = app.gateShell(context.Background(), bot, cmd)
	if err == nil || !strings.Contains(err.Error(), "pending approval") {
		t.Fatalf("after take %v", err)
	}
	if len(app.broker.ListPending()) != before+1 {
		t.Fatalf("pending %d want %d", len(app.broker.ListPending()), before+1)
	}
}
