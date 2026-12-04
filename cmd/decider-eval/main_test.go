package main

import (
	"io"
	"strings"
	"testing"
)

func TestBackendFlag(t *testing.T) {
	err := run([]string{"-backend", "nope", "-endpoint", "http://127.0.0.1:9/api/chat"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "backend") {
		t.Fatal(err)
	}
	err = run([]string{"-backend", "granite", "-endpoint", "http://127.0.0.1:9/v1/systemone"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "/api/chat") {
		t.Fatal(err)
	}
	err = run([]string{"-backend", "granite", "-endpoint", "http://example.com/api/chat"}, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("public granite endpoint accepted")
	}
}
