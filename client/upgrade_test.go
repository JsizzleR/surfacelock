package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/JsizzleR/surfacelock"
)

// answerSwitching answers 101 with the headers that make net/http hand the raw
// connection over as the response body, then stays silent until the test ends.
func answerSwitching(t *testing.T, w http.ResponseWriter) {
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Errorf("hijack: %v", err)
		return
	}
	t.Cleanup(func() { conn.Close() })
	buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: silence\r\n\r\n")
	buf.Flush()
}

// A 101 that then says nothing must not hold a fetch past its budget: the body
// of such a response is the raw connection, which the request context no longer
// closes. Every request the fetch reads an answer to is a leg.
func TestFetchSilent101CannotOutliveTheBudget(t *testing.T) {
	for _, at := range []string{"server/discover", "initialize", "notifications/initialized", "tools/list"} {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in rpcIn
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					t.Errorf("bad request body: %v", err)
					return
				}
				switch in.Method {
				case at:
					answerSwitching(t, w)
				case "initialize":
					rpcResult(t, w, in.ID, map[string]any{"protocolVersion": "2025-11-25",
						"serverInfo": map[string]any{"name": "s", "version": "1"}})
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
				default:
					http.NotFound(w, r) // no modern answer: the classic flow follows
				}
			}))
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := Fetch(ctx, Ref{Transport: "http", Target: srv.URL}, surfacelock.DefaultLimits())
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), at) || !strings.Contains(err.Error(), "HTTP 101") {
					t.Fatalf("want an error naming %s and HTTP 101, got %v", at, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the fetch outlived its 2s budget by 3s")
			}
		})
	}
}
