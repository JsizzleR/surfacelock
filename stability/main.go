// tools.lock P0 spike probe — measures tools/list byte-stability post-JCS (RFC 8785).
// See CRITERION.md (pre-registered before the first probe) and README.md.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Server is one corpus row.
type Server struct {
	ID     string
	Kind   string // http | npx | uvx | cmd | excluded
	Target string
	Args   []string
	Env    []string
	Notes  string
}

func loadCorpus(path string) ([]Server, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Server
	for ln, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 6 {
			return nil, fmt.Errorf("corpus line %d: want 6 tab-separated fields, got %d", ln+1, len(f))
		}
		s := Server{ID: f[0], Kind: f[1], Target: f[2], Notes: f[5]}
		if f[3] != "-" {
			s.Args = strings.Fields(f[3])
		}
		if f[4] != "-" {
			s.Env = strings.Split(f[4], "||")
		}
		out = append(out, s)
	}
	return out, nil
}

// CallResult is the raw capture of one fully-paginated tools/list call (one fresh session).
type CallResult struct {
	ID              string            `json:"id"`
	Pass            int               `json:"pass"`
	Kind            string            `json:"kind"`
	Target          string            `json:"target"`
	Started         time.Time         `json:"started"`
	Finished        time.Time         `json:"finished"`
	ProtocolVersion string            `json:"protocol_version,omitempty"`
	ServerInfo      json.RawMessage   `json:"server_info,omitempty"`
	SessionID       string            `json:"session_id,omitempty"`
	Pages           []json.RawMessage `json:"pages,omitempty"`
	ToolCount       int               `json:"tool_count"`
	Error           string            `json:"error,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: toolslock-probe probe|analyze [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "probe":
		runProbe(os.Args[2:])
	case "analyze":
		runAnalyze(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func runProbe(argv []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	corpus := fs.String("corpus", "corpus.tsv", "corpus manifest")
	pass := fs.Int("pass", 0, "pass number (1-5; 0 = smoke)")
	out := fs.String("out", "captures", "output dir")
	conc := fs.Int("concurrency", 4, "concurrent servers")
	timeout := fs.Duration("timeout", 120*time.Second, "per-server call budget")
	only := fs.String("only", "", "comma-separated server ids (default: all probeable)")
	fs.Parse(argv)

	servers, err := loadCorpus(*corpus)
	if err != nil {
		fatal(err)
	}
	var pick []Server
	onlySet := map[string]bool{}
	for _, id := range strings.Split(*only, ",") {
		if id != "" {
			onlySet[id] = true
		}
	}
	for _, s := range servers {
		if s.Kind == "excluded" {
			continue
		}
		if len(onlySet) > 0 && !onlySet[s.ID] {
			continue
		}
		pick = append(pick, s)
	}
	dir := filepath.Join(*out, fmt.Sprintf("pass%d", *pass))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fatal(err)
	}

	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	nOK, nFail := 0, 0
	for _, s := range pick {
		wg.Add(1)
		go func(s Server) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			res := probeOne(ctx, s, *pass)
			b, err := json.MarshalIndent(res, "", " ")
			if err != nil {
				fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, s.ID+".json"), b, 0o644); err != nil {
				fatal(err)
			}
			mu.Lock()
			if res.Error == "" {
				nOK++
				fmt.Printf("[pass %d] %-18s OK    tools=%-3d proto=%s (%.1fs)\n", *pass, s.ID, res.ToolCount, res.ProtocolVersion, res.Finished.Sub(res.Started).Seconds())
			} else {
				nFail++
				fmt.Printf("[pass %d] %-18s FAIL  %s\n", *pass, s.ID, truncate(res.Error, 140))
			}
			mu.Unlock()
		}(s)
	}
	wg.Wait()
	fmt.Printf("[pass %d] done: %d ok, %d fail of %d\n", *pass, nOK, nFail, len(pick))
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "toolslock-probe:", err)
	os.Exit(1)
}
