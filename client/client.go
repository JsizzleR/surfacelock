// Package client fetches an MCP server's tool surface over Streamable HTTP or
// stdio, applying the SPEC.md §6 fetch-side admissibility rules (page caps, cursor
// loops, size caps). Both transports are ports of the measured spike client that
// probed the 44-server viability corpus.
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"github.com/JsizzleR/surfacelock"
	"github.com/JsizzleR/surfacelock/internal/httpbody"
)

type rpcError struct {
	Code    rpcCode `json:"code"`
	Message string  `json:"message"`
}

// rpcCode is a JSON-RPC error code: a JSON number of any spelling, since the
// reference client compares the code as a JavaScript number, so -32022.0 is
// -32022 and must not fail the decode before the refusal can be read
// (modernRefusal). null reads as no code, as json.Number reads it. Any other
// token is refused, with fixed text: json.Number
// alone would take the string "-32022" as a number, and its refusal of any
// other string quotes the whole string, up to the page cap.
type rpcCode string

func (c *rpcCode) UnmarshalJSON(b []byte) error {
	var n json.Number
	if len(b) == 0 || b[0] == '"' || json.Unmarshal(b, &n) != nil {
		return errors.New("the error code is not a JSON number")
	}
	*c = rpcCode(n)
	return nil
}

type envelope struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
	raw    []byte          // the message as received, kept only for an error answer (stdio)
	bad    error           // set by the stdio reader: the message cannot be read as one answer (answerKeys)
}

// answerError is a message the client cannot read as one JSON-RPC answer the
// way an exact-key reader would. It is never classified: a server/discover
// that draws one ends the fetch (classifyDiscoverFailure).
type answerError struct{ text string }

func (e *answerError) Error() string { return e.text }

// answerKeys refuses a message carrying a case-variant of an envelope key at
// its top level. The envelope is a struct, which encoding/json fills by
// case-folded name, last wins, while a JSON-RPC peer (and modernRefusal) reads
// the exact key: {"error":{...},"ERROR":null} would be a refusal to one reader
// and an empty answer to the other, and {"id":2,"ID":1} two different answers.
func answerKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return nil // the caller's own decode reports it
	}
	for k := range top {
		for _, want := range [...]string{"id", "method", "result", "error"} {
			if k != want && strings.EqualFold(k, want) {
				return &answerError{fmt.Sprintf("the message carries a case-variant of %q: %+q", want, k)}
			}
		}
	}
	// Both members, whatever their values: the envelope reads "error":null as
	// no error, while a reader that decides by key presence (the proxy) reads
	// an error answer.
	_, hasResult := top["result"]
	if _, hasError := top["error"]; hasResult && hasError {
		return &answerError{"the message carries both a result and an error"}
	}
	return nil
}

// answerResult is the result of a decoded answer to the request: an error
// answer, or a result, and never neither (answerKeys refused both).
func answerResult(method string, env *envelope, raw []byte) (json.RawMessage, error) {
	if env.Error != nil {
		return nil, newRPCCallError(method, env.Error, raw)
	}
	if env.Result == nil {
		return nil, &answerError{method + ": the answer carries neither result nor error"}
	}
	return env.Result, nil
}

// rpcCallError is a JSON-RPC error answer, kept with the message bytes it came
// in so a server/discover refusal can be classified exactly (modernRefusal).
type rpcCallError struct {
	text string
	raw  []byte
}

func (e *rpcCallError) Error() string { return e.text }

func newRPCCallError(method string, e *rpcError, raw []byte) error {
	code := string(e.Code) // number syntax only, but of any length
	if len(code) > 32 {
		code = code[:32] + "..."
	}
	return &rpcCallError{text: fmt.Sprintf("%s: rpc error %s: %q", method, code, e.Message), raw: raw}
}

// httpStatusError is a non-2xx answer, kept with its status and its body (up
// to the page cap; cut when longer) so a server/discover refusal can be
// classified. Its text quotes only the body's first 300 bytes.
type httpStatusError struct {
	text   string
	status int
	body   []byte
	cut    bool
}

func (e *httpStatusError) Error() string { return e.text }

type session interface {
	call(ctx context.Context, method string, params any) (json.RawMessage, error)
	notify(ctx context.Context, method string, params any) error
	close(ctx context.Context)
}

func marshalReq(id int64, method string, params any) ([]byte, error) {
	m := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	return json.Marshal(m)
}

func marshalNotify(method string, params any) ([]byte, error) {
	m := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		m["params"] = params
	}
	return json.Marshal(m)
}

func resultFromMessage(raw []byte, id int64, method string) (json.RawMessage, error) {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s: bad json response: %w", method, err)
	}
	if err := answerKeys(raw); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if !idMatches(env.ID, id) {
		return nil, fmt.Errorf("%s: response id mismatch", method)
	}
	return answerResult(method, &env, raw)
}

func idMatches(raw json.RawMessage, id int64) bool {
	if len(raw) == 0 {
		return false
	}
	var got int64
	if err := json.Unmarshal(raw, &got); err == nil {
		return got == id
	}
	var s string // some servers echo numeric ids back as strings
	if err := json.Unmarshal(raw, &s); err == nil {
		return s == fmt.Sprint(id)
	}
	return false
}

// readCapped reads at most limit bytes and fails closed if the source has more:
// a truncated hostile payload must be a refusal, never a silently shortened parse.
func readCapped(r io.Reader, limit int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", surfacelock.ErrInadmissible, limit)
	}
	return b, nil
}

// ---- Streamable HTTP transport ----

type httpSession struct {
	url       string
	client    *http.Client
	headers   surfacelock.Headers // static, applied first so the protocol's own headers win
	sessionID string
	proto     string // sent as MCP-Protocol-Version: the negotiated era after initialize, the offered one on a stateless session
	stateless bool   // every request also mirrors its method as Mcp-Method (2026-07-28 request metadata)
	nextID    int64
	pageCap   int
}

func newHTTPSession(url string, pageCap int, injected *http.Client, headers surfacelock.Headers) *httpSession {
	c := injected
	if c == nil {
		c = &http.Client{CheckRedirect: refuseRedirect}
	} else if len(headers) > 0 && c.CheckRedirect == nil {
		// AN INJECTED CLIENT DOES NOT GET TO OPT OUT OF THIS. Ref.HTTPClient
		// exists so a caller can pin a DialContext or a transport; it is not a
		// way to re-enable redirect-following while carrying a credential. A
		// shallow copy keeps everything the caller chose and adds only the
		// policy — the caller's own CheckRedirect, if they set one, is left
		// alone, because then they have made the decision explicitly.
		cp := *c
		cp.CheckRedirect = refuseRedirect
		c = &cp
	}
	// CLONED: the caller keeps its map. Without this a mutation after Validate
	// both defeats the validation and races the goroutines reading it.
	return &httpSession{url: url, client: c, nextID: 1, pageCap: pageCap, headers: headers.Clone()}
}

// refuseRedirect stops net/http from following a 3xx. A redirect is a request
// this package did not build, to a host the UPSTREAM chose, and net/http strips
// only six credential header names — by HOSTNAME, so `Authorization` survives a
// redirect to a subdomain, to another port, and from https to http, while a
// vendor name like `X-Api-Key` survives to anywhere at all. Every static header
// is a credential by construction, so following a redirect hands it to whoever
// the untrusted server names.
//
// It is also wrong independent of credentials: a verifier that follows a
// redirect did not fetch the target it locked. Returning ErrUseLastResponse
// surfaces the 3xx as the response, so the caller reports an honest
// "HTTP 302" transport failure rather than a silent retarget.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// newRequest is the ONLY place this session builds an HTTP request. Every
// request it makes must carry the caller's static headers — a credential absent
// from one path is a 401 on that path alone, which reads as a server fault and
// not as a missing header (the session-teardown DELETE is exactly that path: its
// failure is silent by design). Keeping construction in one function is what
// makes "every request" checkable rather than remembered; client_headers_test.go
// gates that no other request is built here.
func (h *httpSession) newRequest(ctx context.Context, method string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, h.url, body)
	if err != nil {
		return nil, err
	}
	h.headers.Apply(req)
	return req, nil
}

func (h *httpSession) post(ctx context.Context, method string, body []byte) (*http.Response, error) {
	req, err := h.newRequest(ctx, http.MethodPost, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "surfacelock/0.1")
	if h.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", h.sessionID)
	}
	if h.proto != "" {
		req.Header.Set("MCP-Protocol-Version", h.proto)
	}
	// The 2026-07-28 Streamable HTTP transport mirrors body fields into headers
	// so an intermediary can route without parsing, and a server MUST refuse a
	// request whose headers are missing or disagree with its body (-32020;
	// measured: the reference TypeScript SDK refuses server/discover without
	// them). Mcp-Name is owed only by named invocations (tools/call,
	// resources/read, prompts/get, and tasks/* under SEP-2663), none of which
	// this client sends. A classic-flow request carries neither: the earlier
	// revisions define no such header.
	if h.stateless {
		req.Header.Set("Mcp-Method", method)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	httpbody.DropSwitched(resp)
	return resp, nil
}

func (h *httpSession) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := h.nextID
	h.nextID++
	body, err := marshalReq(id, method, params)
	if err != nil {
		return nil, err
	}
	resp, err := h.post(ctx, method, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.sessionID = sid
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The whole body up to the page cap, so a modern refusal can be read; a
		// body that runs past it, or breaks off, is cut and never classified.
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, int64(h.pageCap)+1))
		cut := rerr != nil || len(body) > h.pageCap
		if len(body) > h.pageCap {
			body = body[:h.pageCap]
		}
		snippet := body[:min(len(body), 300)]
		return nil, &httpStatusError{text: fmt.Sprintf("%s: HTTP %d: %q", method, resp.StatusCode, snippet),
			status: resp.StatusCode, body: body, cut: cut}
	}
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "application/json"):
		raw, err := readCapped(resp.Body, h.pageCap)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", method, err)
		}
		return resultFromMessage(raw, id, method)
	case strings.HasPrefix(ct, "text/event-stream"):
		return h.readSSE(resp.Body, id, method)
	default:
		return nil, fmt.Errorf("%s: unexpected content-type %q", method, ct)
	}
}

// readSSE scans events until it finds the JSON-RPC response whose id matches.
func (h *httpSession) readSSE(r io.Reader, id int64, method string) (json.RawMessage, error) {
	// The stream cap is a small multiple of the page cap: a response can arrive
	// after unrelated notification events, but an unbounded stream is a refusal.
	sc := bufio.NewScanner(io.LimitReader(r, int64(h.pageCap)*4))
	sc.Buffer(make([]byte, 64*1024), h.pageCap)
	var data strings.Builder
	flush := func() (json.RawMessage, bool, error) {
		if data.Len() == 0 {
			return nil, false, nil
		}
		payload := data.String()
		data.Reset()
		var env envelope
		if err := json.Unmarshal([]byte(payload), &env); err != nil {
			return nil, false, nil // non-JSON event; skip
		}
		if err := answerKeys([]byte(payload)); err != nil {
			return nil, true, fmt.Errorf("%s: %w", method, err)
		}
		if !idMatches(env.ID, id) {
			return nil, false, nil // notification or other id; skip
		}
		res, err := answerResult(method, &env, []byte(payload))
		return res, true, err
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			res, done, err := flush()
			if done || err != nil {
				return res, err
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			// An event's data lines join with a line feed, as every SSE reader
			// joins them: concatenated, a number or string split across two lines
			// would read as a message no other reader of the stream sees.
			v = strings.TrimPrefix(v, " ")
			if data.Len() > 0 {
				v = "\n" + v
			}
			if data.Len()+len(v) > h.pageCap {
				return nil, fmt.Errorf("%s: %w: sse event exceeds %d bytes", method, surfacelock.ErrInadmissible, h.pageCap)
			}
			data.WriteString(v)
		}
	}
	if res, done, err := flush(); done || err != nil {
		return res, err
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s: %w: sse line exceeds %d bytes", method, surfacelock.ErrInadmissible, h.pageCap)
		}
		return nil, fmt.Errorf("%s: sse read: %w", method, err)
	}
	return nil, fmt.Errorf("%s: sse stream ended without a response for id %d", method, id)
}

func (h *httpSession) notify(ctx context.Context, method string, params any) error {
	body, err := marshalNotify(method, params)
	if err != nil {
		return err
	}
	resp, err := h.post(ctx, method, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
	}
	return nil
}

func (h *httpSession) close(parent context.Context) {
	if h.sessionID == "" {
		return
	}
	// Best-effort session teardown, bounded by BOTH the caller's ctx and a small
	// cap: a hostile server that hands out a session id and then stalls the
	// DELETE must not extend the caller's budget — on context.Background() this
	// was a candidate-triggered 5s overrun of the deploy capture's stated
	// ceiling (adversarial-panel finding, phase-2 gate).
	ctx, cancel := context.WithTimeout(parent, closeTimeout)
	defer cancel()
	req, err := h.newRequest(ctx, http.MethodDelete, nil)
	if err != nil {
		return
	}
	req.Header.Set("Mcp-Session-Id", h.sessionID)
	if resp, err := h.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// ---- stdio transport ----

type stdioSession struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	msgs   chan envelope
	rdErr  chan error
	done   chan struct{} // closed by close(); frees a reader parked on a full msgs
	closed sync.Once
	nextID int64
}

func newStdioSession(argv, extraEnv []string, lineCap int) (*stdioSession, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stderr = io.Discard // must drain or a chatty server blocks on a full pipe
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s := &stdioSession{cmd: cmd, stdin: stdin, msgs: make(chan envelope, 64),
		rdErr: make(chan error, 1), done: make(chan struct{}), nextID: 1}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), lineCap)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 || line[0] != '{' {
				continue // tolerate log lines from misbehaving servers
			}
			var env envelope
			if err := json.Unmarshal(line, &env); err != nil {
				continue
			}
			if env.bad = answerKeys(line); env.Error != nil && env.bad == nil {
				env.raw = append([]byte(nil), line...) // the scanner reuses its buffer
			}
			// Select on done so a reader parked here (consumer stopped draining
			// after ctx cancellation or after the final page) is freed by close()
			// instead of leaking — SIGKILL unblocks a pipe read, never a channel
			// send. Matters for a long-lived importer, not the short-lived CLI.
			select {
			case s.msgs <- env:
			case <-s.done:
				return
			}
		}
		err := sc.Err()
		if err == nil {
			err = errors.New("server closed stdout")
		} else if errors.Is(err, bufio.ErrTooLong) {
			err = fmt.Errorf("%w: stdout line exceeds %d bytes", surfacelock.ErrInadmissible, lineCap)
		}
		s.rdErr <- err
		close(s.msgs)
	}()
	return s, nil
}

func (s *stdioSession) send(ctx context.Context, body []byte) error {
	done := make(chan error, 1)
	go func() {
		_, err := s.stdin.Write(append(body, '\n'))
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *stdioSession) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := s.nextID
	s.nextID++
	body, err := marshalReq(id, method, params)
	if err != nil {
		return nil, err
	}
	if err := s.send(ctx, body); err != nil {
		return nil, fmt.Errorf("%s: write: %w", method, err)
	}
	for {
		select {
		case env, ok := <-s.msgs:
			if !ok {
				return nil, fmt.Errorf("%s: %w", method, <-s.rdErr)
			}
			if env.bad != nil {
				// Before the id: an aliased id is one of the readings in doubt.
				return nil, fmt.Errorf("%s: %w", method, env.bad)
			}
			if !idMatches(env.ID, id) {
				continue // notification or unrelated message
			}
			return answerResult(method, &env, env.raw)
		case <-ctx.Done():
			return nil, fmt.Errorf("%s: %w", method, ctx.Err())
		}
	}
}

func (s *stdioSession) notify(ctx context.Context, method string, params any) error {
	body, err := marshalNotify(method, params)
	if err != nil {
		return err
	}
	return s.send(ctx, body)
}

func (s *stdioSession) close(context.Context) { // SIGKILL+Wait is already bounded; ctx is the interface's, not a budget here
	// Idempotent: a second close() must not signal a REUSED process group after Wait
	// has reaped the pid.
	s.closed.Do(func() {
		close(s.done) // free a reader parked on a full msgs channel
		s.stdin.Close()
		if s.cmd.Process != nil {
			// Kill the whole group: npx/uvx wrap the real server in child processes.
			syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
		}
		s.cmd.Wait()
	})
}
