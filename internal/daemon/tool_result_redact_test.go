package daemon

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

func TestExecuteRedactsToolResultUserinfo(t *testing.T) {
	userPass := "https://bot:lgb-fake-remote-token@github.example/acme/widgets.git"
	tokenOnly := "https://lgb-fake-remote-token@github.example/acme/widgets.git"
	raw := "origin\t" + userPass + " (fetch)\norigin\t" + tokenOnly + " (push)\n"
	secret := "lgb-fake-remote-token"

	for _, tc := range []struct {
		name string
		exec func(context.Context, store.Bot, string, map[string]any) (string, error)
	}{
		{"ok", func(context.Context, store.Bot, string, map[string]any) (string, error) {
			return raw, nil
		}},
		{"error", func(context.Context, store.Bot, string, map[string]any) (string, error) {
			return "", errors.New(raw)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			m := &captureModel{fn: func(req model.ChatRequest) (model.ChatResponse, error) {
				if calls.Add(1) == 1 {
					return model.ChatResponse{ToolCalls: []model.ToolCall{{
						Name: "list_bots", Arguments: map[string]any{},
					}}}, nil
				}
				return model.ChatResponse{Content: "listed remotes"}, nil
			}}
			app := newApp(t, "", m)
			app.toolExec = tc.exec
			srv := serve(t, app)
			bot := createBot(t, srv.URL, "Ada")
			runID := postUser(t, srv.URL, bot.ID, "show remotes")
			waitBot(t, srv.URL, bot.ID, func(b store.Bot) bool {
				return b.Status != "running" && b.LastRunStatus == "done"
			})

			toolText := m.toolText()
			assertUserinfoRedacted(t, "model tool message", toolText, secret)

			recs, err := app.st.RunTools([]string{runID})
			if err != nil {
				t.Fatal(err)
			}
			var stored string
			for _, rec := range recs[runID] {
				if rec.Kind != "call" {
					continue
				}
				stored += rec.Result
			}
			if stored == "" {
				t.Fatal("no run_tools call record")
			}
			assertUserinfoRedacted(t, "run_tools", stored, secret)

			var eventBody string
			for _, f := range runFrames(app, runID) {
				if f.event != "tool_result" {
					continue
				}
				eventBody += string(f.data)
			}
			if eventBody == "" {
				t.Fatal("no tool_result event")
			}
			assertUserinfoRedacted(t, "tool_result event", eventBody, secret)
		})
	}
}

func TestToolResultBodyRedactsUserinfo(t *testing.T) {
	userPass := "https://bot:lgb-fake-remote-token@github.example/acme/widgets.git"
	tokenOnly := "https://lgb-fake-remote-token@github.example/acme/widgets.git"
	secret := "lgb-fake-remote-token"
	assertUserinfoRedacted(t, "result", toolResultBody(userPass+"\n"+tokenOnly, nil), secret)
	assertUserinfoRedacted(t, "error", toolResultBody("ok", errors.New(userPass+"\n"+tokenOnly)), secret)
}

func assertUserinfoRedacted(t *testing.T, where, got, secret string) {
	t.Helper()
	if strings.Contains(got, secret) {
		t.Fatalf("%s still had remote userinfo: %s", where, got)
	}
	if !strings.Contains(got, "://redacted@") {
		t.Fatalf("%s was not rewritten: %s", where, got)
	}
}
