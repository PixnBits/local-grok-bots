//go:build linux

package sandbox

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestPushClientOpenFollowsConnection(t *testing.T) {
	if !PushClientOpen(nil) || !PushClientOpen(context.Background()) {
		t.Fatal("missing client reported closed")
	}
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	path := filepath.Join(shortTempDir(t), "push.sock")
	srv, err := startPush(context.Background(), path, func(ctx context.Context, _ string, _ []string) PushResult {
		entered <- ctx
		<-release
		if PushClientOpen(ctx) {
			return PushResult{Code: 0, Stdout: "git push sent\n"}
		}
		return PushResult{Code: 1, Stderr: "git push denied: command ended\n"}
	}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.close()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePushRequest(conn, ".", []string{"push", "https://github.com/acme/widgets.git"}); err != nil {
		t.Fatal(err)
	}
	var ctx context.Context
	select {
	case ctx = <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}
	if !PushClientOpen(ctx) {
		t.Fatal("client reported closed while connected")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for PushClientOpen(ctx) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if PushClientOpen(ctx) {
		t.Fatal("client reported open after close")
	}
	close(release)
}
