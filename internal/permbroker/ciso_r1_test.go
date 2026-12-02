package permbroker

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// CISO r1 PoC: a complete allow object plus trailing data after the 8KiB
// read cap must not be treated as a successful allow.
func TestCisoPocOversizedBodyAsks(t *testing.T) {
	prefix := `{"verdict":"allow","reason_code":"safe"}`
	if len(prefix) >= decisionBodyLimit {
		t.Fatalf("prefix %d", len(prefix))
	}
	body := append([]byte(prefix), bytes.Repeat([]byte(" "), decisionBodyLimit-len(prefix))...)
	body = append(body, []byte(`{"verdict":"deny"}`)...)

	var gotLen int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLen = len(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	if !strings.Contains(srv.URL, "127.0.0.1") && !strings.Contains(srv.URL, "[::1]") {
		t.Fatalf("not loopback")
	}
	dm, err := NewDecisionModel(srv.URL, "m", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e, ws := readonlyEngine(t, true)
	e.SetDecisionModel(dm, true)
	d := readonlyEval(e, ws, "cat /work/x")
	if gotLen <= decisionBodyLimit {
		t.Fatalf("server body %d", gotLen)
	}
	if d.Verdict == VerdictAllow {
		t.Fatalf("oversized body allowed: %+v", d)
	}
}
