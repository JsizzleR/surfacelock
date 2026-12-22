package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A 101 that then says nothing must be reported at once and must not hold
// Close: its body is the raw connection, which cancelling the session no longer
// closes, and Close waits for the goroutine reading it.
func TestHTTPBackendSilent101IsTransportAndCannotHoldClose(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		t.Cleanup(func() { conn.Close() })
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: silence\r\n\r\n")
		buf.Flush()
	}))
	t.Cleanup(ts.Close)
	b, err := newHTTPBackend(ts.URL, nil, func(string, ...any) {}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Send(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case fr := <-b.Frames():
		if !strings.Contains(string(fr), "upstream HTTP 101") {
			t.Errorf("want a transport failure naming HTTP 101, got %s", fr)
		}
	case <-time.After(3 * time.Second):
		t.Error("no answer to the client 3s after the upstream's 101")
	}
	closed := make(chan struct{})
	go func() { b.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close is still waiting on the switched connection after 3s")
	}
}
