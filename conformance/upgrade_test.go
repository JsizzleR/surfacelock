package conformance

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A 101 that then says nothing must not hold a probe past its bound: the body
// is the raw connection, which the exchange's context no longer closes.
func TestHTTPConnSilent101CannotOutliveItsBound(t *testing.T) {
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
	bounded := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		t.Cleanup(cancel)
		return ctx
	}
	// A client with no Timeout of its own, as an injected one may be: the
	// default client's Timeout is not what is under test.
	h := &HTTPConn{URL: ts.URL, Client: &http.Client{}, sessionID: "s"}
	status := func(ex *Exchange) {
		if ex.Status != http.StatusSwitchingProtocols {
			t.Errorf("want status 101 recorded, got %d (err %q)", ex.Status, ex.Err)
		}
	}
	for name, run := range map[string]func(){
		"POST":   func() { status(h.Roundtrip(bounded(), "p", []byte(`{}`), nil, 1)) },
		"GET":    func() { status(h.Get(bounded(), "g", nil)) },
		"DELETE": h.Close,
	} {
		done := make(chan struct{})
		go func() { run(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: still reading the switched connection after 5s", name)
		}
	}
}
