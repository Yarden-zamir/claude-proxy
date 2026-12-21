// Package testsocket runs local plugin protocol fixtures over the native transport.
package testsocket

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

func Pair(t *testing.T, ctx context.Context) (*kitshn.Client, net.Conn) {
	t.Helper()
	ln, path := Listen(t)
	defer ln.Close()
	// A Windows pipe needs a pending Accept before the client can connect.
	accepted := make(chan net.Conn, 1)
	go func() { conn, _ := ln.Accept(); accepted <- conn }()
	client, err := kitshn.StartAt(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	select {
	case conn := <-accepted:
		if conn == nil {
			t.Fatal("accept failed")
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return client, conn
	case <-time.After(5 * time.Second):
		t.Fatal("no plugin connection")
	}
	return nil, nil
}
