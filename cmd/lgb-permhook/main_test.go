package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lgb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func stdinJSON(cmd string) string {
	b, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "sess",
		"cwd":             "/work",
		"tool_name":       "Bash",
		"tool_input":      map[string]string{"command": cmd},
		"tool_use_id":     "toolu_test",
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func runHook(args []string, stdin string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func assertDeny(t *testing.T, code int, stdout, stderr string) {
	t.Helper()
	if code != 2 {
		t.Fatalf("exit %d, want 2\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout json: %v %s", err, stdout)
	}
	hook, _ := doc["hookSpecificOutput"].(map[string]any)
	if hook["permissionDecision"] != "deny" || hook["hookEventName"] != "PreToolUse" {
		t.Fatalf("stdout %+v", doc)
	}
	if strings.TrimSpace(stderr) == "" {
		t.Fatal("stderr reason empty")
	}
}

func TestGolden_DaemonStopped(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "no-such.sock")
	code, stdout, stderr := runHook([]string{sock}, stdinJSON("echo hi"))
	assertDeny(t, code, stdout, stderr)
}

func TestHookDeadlineOrder(t *testing.T) {
	const settingsTimeout = 30 * time.Second
	const socketEvaluate = 15 * time.Second
	if hookDeadlineDefault != 18*time.Second {
		t.Fatalf("deadline %s", hookDeadlineDefault)
	}
	if !(socketEvaluate < hookDeadlineDefault && hookDeadlineDefault < settingsTimeout) {
		t.Fatalf("order socket %s hook %s settings %s", socketEvaluate, hookDeadlineDefault, settingsTimeout)
	}
	if settingsTimeout-hookDeadlineDefault < 5*time.Second {
		t.Fatal("settings timeout margin")
	}
}

func TestGolden_DaemonHangPastDeadline(t *testing.T) {
	old := hookDeadline
	hookDeadline = 200 * time.Millisecond
	t.Cleanup(func() { hookDeadline = old })
	sock := filepath.Join(shortTempDir(t), "hang.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Read the request and hold the connection. Closing after the read
	// would be a missing reply, not the hook giving up on its deadline.
	held := make(chan struct{})
	t.Cleanup(func() { close(held) })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		<-held
	}()
	start := time.Now()
	code, stdout, stderr := runHook([]string{sock}, stdinJSON("echo hi"))
	elapsed := time.Since(start)
	assertDeny(t, code, stdout, stderr)
	if !strings.Contains(stderr, "timed out awaiting a decision") || !strings.Contains(stdout, "timed out awaiting a decision") {
		t.Fatalf("stdout %s stderr %s", stdout, stderr)
	}
	if strings.TrimSpace(stderr) == "denied" || strings.Contains(stderr, "pending approval") {
		t.Fatalf("stderr %s", stderr)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("hook returned in %s, want well under the 30s settings timeout", elapsed)
	}
}

func TestHookPassesPendingApproval(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const reason = "pending approval p_abc; do not retry the identical command until told approved"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		_, _ = c.Write([]byte(`{"verdict":"deny","reason":"` + reason + `"}`))
	}()
	code, stdout, stderr := runHook([]string{sock}, stdinJSON("echo hi"))
	assertDeny(t, code, stdout, stderr)
	if !strings.Contains(stdout, reason) || !strings.Contains(stderr, reason) {
		t.Fatalf("stdout %s stderr %s", stdout, stderr)
	}
}

func TestGolden_GarbageEmptyUnknownOversizedVerdict(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"garbage", "this is not json"},
		{"empty", "{}"},
		{"unknown", `{"verdict":"ask","reason":"no"}`},
		{"wrong-case", `{"verdict":"ALLOW","reason":"no"}`},
		{"extra", `{"verdict":"allow","reason":"no","extra":true}`},
		{"oversized", strings.Repeat("x", maxReply+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(shortTempDir(t), "s.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
				_, _ = c.Write([]byte(tc.body))
			}()
			code, stdout, stderr := runHook([]string{sock}, stdinJSON("echo hi"))
			assertDeny(t, code, stdout, stderr)
		})
	}
}

func TestHookAllowsOnlyExactAllow(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		_, _ = c.Write([]byte(`{"verdict":"allow","reason":"approved"}`))
	}()
	code, stdout, stderr := runHook([]string{sock}, stdinJSON("echo hi"))
	if code != 0 {
		t.Fatalf("exit %d stderr %s", code, stderr)
	}
	if !strings.Contains(stdout, `"permissionDecision":"allow"`) {
		t.Fatalf("stdout %s", stdout)
	}
	if strings.TrimSpace(stderr) != "" {
		t.Fatalf("allow wrote stderr %q", stderr)
	}
}

func TestHookRejectsBadInvocation(t *testing.T) {
	code, stdout, stderr := runHook(nil, stdinJSON("echo hi"))
	assertDeny(t, code, stdout, stderr)
	code, stdout, stderr = runHook([]string{"relative.sock"}, stdinJSON("echo hi"))
	assertDeny(t, code, stdout, stderr)
	code, stdout, stderr = runHook([]string{"/tmp/a.sock", "extra"}, stdinJSON("echo hi"))
	assertDeny(t, code, stdout, stderr)
}
