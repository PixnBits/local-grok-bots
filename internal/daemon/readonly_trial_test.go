package daemon

import (
	"net/http"
	"strings"
	"testing"

	"github.com/PixnBits/local-grok-bots/internal/model"
	"github.com/PixnBits/local-grok-bots/internal/store"
)

func TestBotNameMustBeGitAuthor(t *testing.T) {
	if _, err := cleanName("SelfHost Trial"); err == nil || !strings.Contains(err.Error(), "not a valid git author") {
		t.Fatalf("cleanName %v", err)
	}
	if got, err := cleanName("SelfHost-Trial"); err != nil || got != "SelfHost-Trial" {
		t.Fatalf("valid %q %v", got, err)
	}
	app := newApp(t, "", fakeModel{fn: func(model.ChatRequest) (model.ChatResponse, error) {
		return model.ChatResponse{Content: "no"}, nil
	}})
	srv := serve(t, app)
	res, b := do(t, "POST", srv.URL+"/api/bots", map[string]any{"name": "SelfHost Trial", "description": "stay"}, "")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "not a valid git author") {
		t.Fatalf("create %d %s", res.StatusCode, b)
	}
	res, b = do(t, "POST", srv.URL+"/api/bots", map[string]any{"name": "SelfHost-Trial", "description": "stay"}, "")
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("valid create %d %s", res.StatusCode, b)
	}
	var bot store.Bot
	decodeJSON(t, b, &bot)
	if bot.Name != "SelfHost-Trial" {
		t.Fatalf("stored %q", bot.Name)
	}
	res, b = do(t, "PATCH", srv.URL+"/api/bots/"+bot.ID, map[string]any{"name": "SelfHost Trial"}, "")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "not a valid git author") {
		t.Fatalf("patch %d %s", res.StatusCode, b)
	}
	if got := fetchBot(t, srv.URL, bot.ID); got.Name != "SelfHost-Trial" {
		t.Fatalf("patch stored %q", got.Name)
	}
	res, b = do(t, "PATCH", srv.URL+"/api/bots/"+bot.ID, map[string]any{"name": "SelfHost-Trial2"}, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("valid patch %d %s", res.StatusCode, b)
	}
	caller, err := app.st.CreateBot("Caller", "tools", nil, "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.dispatchTool(t.Context(), caller, "create_bot", map[string]any{"name": "SelfHost Trial"}); err == nil || !strings.Contains(err.Error(), "not a valid git author") {
		t.Fatalf("tool create %v", err)
	}
	if _, err := app.dispatchTool(t.Context(), caller, "update_bot", map[string]any{"id": bot.ID, "name": "SelfHost Trial"}); err == nil || !strings.Contains(err.Error(), "not a valid git author") {
		t.Fatalf("tool patch %v", err)
	}
}

func TestCancelEmptyBodyNoContentType(t *testing.T) {
	app := newApp(t, "", fakeModel{fn: func(model.ChatRequest) (model.ChatResponse, error) {
		return model.ChatResponse{Content: "no"}, nil
	}})
	srv := serve(t, app)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/bots/missing/runs/missing/cancel", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnsupportedMediaType {
		t.Fatalf("cancel status %d", res.StatusCode)
	}
	other, err := http.NewRequest(http.MethodPost, srv.URL+"/api/bots", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(other)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("create without content type %d", res.StatusCode)
	}
}
