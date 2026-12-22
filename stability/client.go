package main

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
	"syscall"
	"time"
)

const offeredProtocolVersion = "2026-07-28"

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type envelope struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
}

type session interface {
	call(ctx context.Context, method string, params any) (json.RawMessage, error)
	notify(ctx context.Context, method string, params any) error
	close()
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

// ---- Streamable HTTP transport ----

type httpSession struct {
	url       string
	client    *http.Client
	sessionID string
	proto     string // negotiated; sent as MCP-Protocol-Version after initialize
	nextID    int64
}

func newHTTPSession(url string) *httpSession {
	return &httpSession{url: url, client: &http.Client{}, nextID: 1}
}

func (h *httpSession) post(ctx context.Context, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "toolslock-p0-probe/0.1.0")
	if h.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", h.sessionID)
	}
	if h.proto != "" {
		req.Header.Set("MCP-Protocol-Version", h.proto)
	}
	return h.client.Do(req)
}

func (h *httpSession) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := h.nextID
	h.nextID++
	body, err := marshalReq(id, method, params)
	if err != nil {
		return nil, err
	}
	resp, err := h.post(ctx, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.sessionID = sid
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, fmt.Errorf("%s: HTTP %d: %s", method, resp.StatusCode, snippet)
	}
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "application/json"):
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return nil, err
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
	sc := bufio.NewScanner(io.LimitReader(r, 64<<20))
	sc.Buffer(make([]byte, 64*1024), 32<<20)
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
		if !idMatches(env.ID, id) {
			return nil, false, nil // notification or other id; skip
		}
		if env.Error != nil {
			return nil, true, fmt.Errorf("%s: rpc error %d: %s", method, env.Error.Code, env.Error.Message)
		}
		return env.Result, true, nil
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
			data.WriteString(strings.TrimPrefix(v, " "))
		}
	}
	if res, done, err := flush(); done || err != nil {
		return res, err
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: sse read: %w", method, err)
	}
	return nil, fmt.Errorf("%s: sse stream ended without a response for id %d", method, id)
}

func (h *httpSession) notify(ctx context.Context, method string, params any) error {
	body, err := marshalNotify(method, params)
	if err != nil {
		return err
	}
	resp, err := h.post(ctx, body)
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

func (h *httpSession) close() {
	if h.sessionID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, h.url, nil)
	if err != nil {
		return
	}
	req.Header.Set("Mcp-Session-Id", h.sessionID)
	if resp, err := h.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

func resultFromMessage(raw []byte, id int64, method string) (json.RawMessage, error) {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s: bad json response: %w", method, err)
	}
	if !idMatches(env.ID, id) {
		return nil, fmt.Errorf("%s: response id mismatch", method)
	}
	if env.Error != nil {
		return nil, fmt.Errorf("%s: rpc error %d: %s", method, env.Error.Code, env.Error.Message)
	}
	return env.Result, nil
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

// ---- stdio transport ----

type stdioSession struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	msgs   chan envelope
	rdErr  chan error
	nextID int64
}

func newStdioSession(argv []string, extraEnv []string) (*stdioSession, error) {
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
	s := &stdioSession{cmd: cmd, stdin: stdin, msgs: make(chan envelope, 64), rdErr: make(chan error, 1), nextID: 1}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 32<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 || line[0] != '{' {
				continue // tolerate log lines from misbehaving servers
			}
			var env envelope
			if err := json.Unmarshal(line, &env); err != nil {
				continue
			}
			s.msgs <- env
		}
		err := sc.Err()
		if err == nil {
			err = errors.New("server closed stdout")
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
				return nil, fmt.Errorf("%s: %v", method, <-s.rdErr)
			}
			if !idMatches(env.ID, id) {
				continue // notification or unrelated message
			}
			if env.Error != nil {
				return nil, fmt.Errorf("%s: rpc error %d: %s", method, env.Error.Code, env.Error.Message)
			}
			return env.Result, nil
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

func (s *stdioSession) close() {
	s.stdin.Close()
	if s.cmd.Process != nil {
		// Kill the whole process group: npx/uvx wrap the real server in child processes.
		syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	}
	s.cmd.Wait()
}

// ---- the probe itself ----

type initializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	ServerInfo      json.RawMessage `json:"serverInfo"`
}

type toolsListPage struct {
	Tools      []json.RawMessage `json:"tools"`
	NextCursor string            `json:"nextCursor"`
}

func probeOne(ctx context.Context, s Server, pass int) *CallResult {
	res := &CallResult{ID: s.ID, Pass: pass, Kind: s.Kind, Target: s.Target, Started: time.Now()}
	defer func() { res.Finished = time.Now() }()

	var sess session
	var err error
	switch s.Kind {
	case "http":
		sess = newHTTPSession(s.Target)
	case "npx":
		sess, err = newStdioSession(append([]string{"npx", "-y", s.Target}, s.Args...), s.Env)
	case "uvx":
		// "mcp<2" pins the SDK era alongside the server pin: mcp 2.0.0 (2026) renamed
		// McpError and breaks every pre-2.0 server when uvx resolves the SDK unpinned.
		sess, err = newStdioSession(append([]string{"uvx", "--with", "mcp<2", s.Target}, s.Args...), s.Env)
	case "cmd":
		sess, err = newStdioSession(append([]string{s.Target}, s.Args...), s.Env)
	default:
		err = fmt.Errorf("unknown kind %q", s.Kind)
	}
	if err != nil {
		res.Error = "start: " + err.Error()
		return res
	}
	defer sess.close()

	initParams := map[string]any{
		"protocolVersion": offeredProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "toolslock-p0-probe", "version": "0.1.0"},
	}
	initRaw, err := sess.call(ctx, "initialize", initParams)
	if err != nil {
		res.Error = "initialize: " + err.Error()
		return res
	}
	var ir initializeResult
	if err := json.Unmarshal(initRaw, &ir); err != nil {
		res.Error = "initialize: bad result: " + err.Error()
		return res
	}
	res.ProtocolVersion = ir.ProtocolVersion
	res.ServerInfo = ir.ServerInfo
	if h, ok := sess.(*httpSession); ok {
		h.proto = ir.ProtocolVersion
		res.SessionID = h.sessionID
	}
	if err := sess.notify(ctx, "notifications/initialized", nil); err != nil {
		res.Error = "initialized notification: " + err.Error()
		return res
	}

	cursor := ""
	for {
		var params any = map[string]any{}
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		raw, err := sess.call(ctx, "tools/list", params)
		if err != nil {
			res.Error = "tools/list: " + err.Error()
			return res
		}
		res.Pages = append(res.Pages, raw)
		var page toolsListPage
		if err := json.Unmarshal(raw, &page); err != nil {
			res.Error = "tools/list: bad page: " + err.Error()
			return res
		}
		res.ToolCount += len(page.Tools)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if len(res.Pages) > 100 {
			res.Error = "tools/list: >100 pages, aborting (cursor loop?)"
			return res
		}
	}
	return res
}
