package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJailWorkTmpPersists(t *testing.T) {
	ws := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := prepare(ctx, Request{Workspace: ws, Command: "true"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if !envHas(p.env, "TMPDIR=/work/.tmp") {
		t.Fatal(strings.Join(p.env, "\n"))
	}
	dir := filepath.Join(ws, ".tmp")
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("tmp: %v", err)
	}
	marker := filepath.Join(dir, "keep")
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p2, err := prepare(ctx, Request{Workspace: ws, Command: "true"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.close()
	if !envHas(p2.env, "TMPDIR=/work/.tmp") {
		t.Fatal(strings.Join(p2.env, "\n"))
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("temp file did not survive: %v", err)
	}

	linked := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(linked, ".tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(ctx, Request{Workspace: linked, Command: "true"}, linked); err == nil {
		t.Fatal("symlink temp dir was accepted")
	}

	fileWS := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileWS, ".tmp"), []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(ctx, Request{Workspace: fileWS, Command: "true"}, fileWS); err == nil {
		t.Fatal("file temp dir was accepted")
	}
}
