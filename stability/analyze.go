package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/gowebpki/jcs"
)

type toolHashes struct {
	Name    string
	HTool   string // sha256(JCS(whole tool object))
	HSchema string // sha256(JCS(inputSchema)), "absent" if missing
	HDesc   string // sha256(JCS(description)), "absent" if missing
	Canon   []byte // canonical bytes of the whole tool object (for drift diffs)
}

type callSurface struct {
	Pass        int
	OK          bool
	Err         string
	Proto       string
	Tools       map[string]toolHashes
	Order       []string
	SurfaceHash string
	OrderHash   string
	DupNames    []string
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h)
}

func jcsHash(raw json.RawMessage) (string, []byte, error) {
	canon, err := jcs.Transform(raw)
	if err != nil {
		return "", nil, err
	}
	return sha256hex(canon), canon, nil
}

func surfaceOf(cr *CallResult) *callSurface {
	cs := &callSurface{Pass: cr.Pass, Proto: cr.ProtocolVersion, Tools: map[string]toolHashes{}}
	if cr.Error != "" {
		cs.Err = cr.Error
		return cs
	}
	for _, page := range cr.Pages {
		var p toolsListPage
		if err := json.Unmarshal(page, &p); err != nil {
			cs.Err = "analyze: bad page: " + err.Error()
			return cs
		}
		for _, rawTool := range p.Tools {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(rawTool, &fields); err != nil {
				cs.Err = "analyze: bad tool: " + err.Error()
				return cs
			}
			var name string
			if err := json.Unmarshal(fields["name"], &name); err != nil {
				cs.Err = "analyze: tool without a name"
				return cs
			}
			th := toolHashes{Name: name, HSchema: "absent", HDesc: "absent"}
			var err error
			th.HTool, th.Canon, err = jcsHash(rawTool)
			if err != nil {
				cs.Err = "analyze: jcs(tool " + name + "): " + err.Error()
				return cs
			}
			if r, ok := fields["inputSchema"]; ok {
				if th.HSchema, _, err = jcsHash(r); err != nil {
					cs.Err = "analyze: jcs(schema " + name + "): " + err.Error()
					return cs
				}
			}
			if r, ok := fields["description"]; ok {
				if th.HDesc, _, err = jcsHash(r); err != nil {
					cs.Err = "analyze: jcs(desc " + name + "): " + err.Error()
					return cs
				}
			}
			if _, dup := cs.Tools[name]; dup {
				cs.DupNames = append(cs.DupNames, name)
			}
			cs.Tools[name] = th
			cs.Order = append(cs.Order, name)
		}
	}
	names := make([]string, 0, len(cs.Tools))
	for n := range cs.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	var sb, ob strings.Builder
	for _, n := range names {
		fmt.Fprintf(&sb, "%s:%s\n", n, cs.Tools[n].HTool)
	}
	for _, n := range cs.Order {
		fmt.Fprintf(&ob, "%s\n", n)
	}
	cs.SurfaceHash = sha256hex([]byte(sb.String()))
	cs.OrderHash = sha256hex([]byte(ob.String()))
	cs.OK = true
	return cs
}

// normalizeArraysAsMultisets renders a parsed JSON value with object keys sorted AND
// arrays treated as multisets (element order erased). Two canonical forms that differ
// as bytes but agree under this rendering differ ONLY in array ordering — class (a).
func normalizeArraysAsMultisets(v any) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var sb strings.Builder
		sb.WriteString("{")
		for i, k := range keys {
			if i > 0 {
				sb.WriteString(",")
			}
			sb.WriteString(strconv.Quote(k) + ":" + normalizeArraysAsMultisets(t[k]))
		}
		sb.WriteString("}")
		return sb.String()
	case []any:
		elems := make([]string, 0, len(t))
		for _, e := range t {
			elems = append(elems, normalizeArraysAsMultisets(e))
		}
		sort.Strings(elems)
		return "[" + strings.Join(elems, ",") + "]"
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

var timestampish = regexp.MustCompile(`\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}|1[6-9]\d{8,}`)

func classifyToolDrift(a, b toolHashes) string {
	var parts []string
	if a.HDesc != b.HDesc {
		parts = append(parts, "description")
	}
	if a.HSchema != b.HSchema {
		parts = append(parts, "schema")
	}
	if len(parts) == 0 {
		parts = append(parts, "other-field")
	}
	var va, vb any
	json.Unmarshal(a.Canon, &va)
	json.Unmarshal(b.Canon, &vb)
	hint := "content (class c/f — classify manually)"
	if normalizeArraysAsMultisets(va) == normalizeArraysAsMultisets(vb) {
		hint = "array-order-only (class a)"
	} else if timestampish.MatchString(string(a.Canon)) || timestampish.MatchString(string(b.Canon)) {
		hint = "timestamp-like content present (class b?) — verify in drift files"
	}
	return strings.Join(parts, "+") + "; " + hint
}

func runAnalyze(argv []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	captures := fs.String("captures", "captures", "captures dir")
	passesArg := fs.String("passes", "1,2,3,4,5", "passes to analyze")
	corpus := fs.String("corpus", "corpus.tsv", "corpus manifest (for kind/notes and exclusions)")
	outDir := fs.String("out", "results", "output dir")
	fs.Parse(argv)

	servers, err := loadCorpus(*corpus)
	if err != nil {
		fatal(err)
	}
	byID := map[string]Server{}
	for _, s := range servers {
		byID[s.ID] = s
	}

	var passes []int
	for _, p := range strings.Split(*passesArg, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			fatal(err)
		}
		passes = append(passes, n)
	}

	// capture id -> pass -> surface
	surfaces := map[string]map[int]*callSurface{}
	for _, p := range passes {
		dir := filepath.Join(*captures, fmt.Sprintf("pass%d", p))
		entries, err := os.ReadDir(dir)
		if err != nil {
			fatal(fmt.Errorf("pass %d: %w", p, err))
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				fatal(err)
			}
			var cr CallResult
			if err := json.Unmarshal(b, &cr); err != nil {
				fatal(fmt.Errorf("%s: %w", e.Name(), err))
			}
			if surfaces[cr.ID] == nil {
				surfaces[cr.ID] = map[int]*callSurface{}
			}
			surfaces[cr.ID][p] = surfaceOf(&cr)
		}
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatal(err)
	}
	var rows []string
	rows = append(rows, "id\tkind\ttarget\tn_ok\tn_calls\tin_denominator\tn_tools\tstable\tdistinct_surfaces\torder_stable\tproto\tfailures")

	ids := make([]string, 0, len(surfaces))
	for id := range surfaces {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	type verdictCounts struct{ denom, stable int }
	var vc verdictCounts
	controlOK := map[string]bool{}
	protoHist := map[string]int{}
	var driftReport strings.Builder

	for _, id := range ids {
		sv := byID[id]
		calls := surfaces[id]
		var okCalls []*callSurface
		nOK, spacedOK := 0, false
		var failMsgs []string
		for _, p := range passes {
			cs, ok := calls[p]
			if !ok {
				failMsgs = append(failMsgs, fmt.Sprintf("pass%d:missing", p))
				continue
			}
			if cs.OK {
				nOK++
				okCalls = append(okCalls, cs)
				if p >= 4 {
					spacedOK = true
				}
			} else {
				failMsgs = append(failMsgs, fmt.Sprintf("pass%d:%s", p, truncate(cs.Err, 90)))
			}
		}
		distinct := map[string]bool{}
		orderDistinct := map[string]bool{}
		nTools, proto := 0, ""
		for _, cs := range okCalls {
			distinct[cs.SurfaceHash] = true
			orderDistinct[cs.OrderHash] = true
			nTools = len(cs.Tools)
			proto = cs.Proto
			if len(cs.DupNames) > 0 {
				fmt.Fprintf(&driftReport, "NOTE %s pass%d: duplicate tool names across pages: %v\n", id, cs.Pass, cs.DupNames)
			}
		}
		stable := len(okCalls) > 0 && len(distinct) == 1
		inDenom := nOK >= 4 && spacedOK && !strings.HasPrefix(id, "control-")
		if proto != "" && !strings.HasPrefix(id, "control-") {
			protoHist[proto]++
		}
		if inDenom {
			vc.denom++
			if stable {
				vc.stable++
			}
		}
		if strings.HasPrefix(id, "control-") {
			want := id == "control-stable"
			controlOK[id] = len(okCalls) >= 4 && (stable == want)
		}

		if len(okCalls) > 1 && !stable {
			base := okCalls[0]
			fmt.Fprintf(&driftReport, "\n== %s (%d distinct surfaces over %d ok calls) ==\n", id, len(distinct), len(okCalls))
			for _, cs := range okCalls[1:] {
				if cs.SurfaceHash == base.SurfaceHash {
					continue
				}
				var added, removed, changed []string
				for n := range cs.Tools {
					if _, ok := base.Tools[n]; !ok {
						added = append(added, n)
					}
				}
				for n, bt := range base.Tools {
					ct, ok := cs.Tools[n]
					if !ok {
						removed = append(removed, n)
						continue
					}
					if bt.HTool != ct.HTool {
						changed = append(changed, n)
					}
				}
				sort.Strings(added)
				sort.Strings(removed)
				sort.Strings(changed)
				fmt.Fprintf(&driftReport, "pass%d vs pass%d: +%d -%d ~%d\n", base.Pass, cs.Pass, len(added), len(removed), len(changed))
				if len(added) > 0 || len(removed) > 0 {
					fmt.Fprintf(&driftReport, "  set change (class c/d — classify manually): added=%v removed=%v\n", added, removed)
				}
				for _, n := range changed {
					fmt.Fprintf(&driftReport, "  ~ %s: %s\n", n, classifyToolDrift(base.Tools[n], cs.Tools[n]))
					dd := filepath.Join(*outDir, "drift", id)
					os.MkdirAll(dd, 0o755)
					os.WriteFile(filepath.Join(dd, fmt.Sprintf("%s.pass%d.json", sanitize(n), base.Pass)), base.Tools[n].Canon, 0o644)
					os.WriteFile(filepath.Join(dd, fmt.Sprintf("%s.pass%d.json", sanitize(n), cs.Pass)), cs.Tools[n].Canon, 0o644)
				}
			}
		}
		if len(okCalls) > 1 && stable && len(orderDistinct) > 1 {
			fmt.Fprintf(&driftReport, "NOTE %s: surface stable but tool ORDER varies across calls (excluded from surface hash by construction)\n", id)
		}

		rows = append(rows, strings.Join([]string{
			id, sv.Kind, sv.Target,
			strconv.Itoa(nOK), strconv.Itoa(len(passes)),
			strconv.FormatBool(inDenom), strconv.Itoa(nTools),
			strconv.FormatBool(stable), strconv.Itoa(len(distinct)),
			strconv.FormatBool(len(orderDistinct) <= 1), proto,
			strings.Join(failMsgs, " | "),
		}, "\t"))
	}

	if err := os.WriteFile(filepath.Join(*outDir, "results.tsv"), []byte(strings.Join(rows, "\n")+"\n"), 0o644); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "drift-report.txt"), []byte(driftReport.String()), 0o644); err != nil {
		fatal(err)
	}

	var excluded []string
	for _, s := range servers {
		if s.Kind == "excluded" {
			excluded = append(excluded, fmt.Sprintf("  %s\t%s\t%s", s.ID, s.Target, s.Notes))
		}
	}

	fmt.Printf("servers probed: %d   denominator (>=4 ok incl. a spaced call): %d   byte-stable: %d (%.1f%%)\n",
		len(ids)-2, vc.denom, vc.stable, pct(vc.stable, vc.denom))
	fmt.Printf("controls: control-stable ok=%v  control-unstable ok=%v  (verdict VOID unless both true)\n",
		controlOK["control-stable"], controlOK["control-unstable"])
	fmt.Println("negotiated protocol revisions (corpus, excl. controls):")
	var protos []string
	for p := range protoHist {
		protos = append(protos, p)
	}
	sort.Strings(protos)
	for _, p := range protos {
		fmt.Printf("  %-12s %d\n", p, protoHist[p])
	}
	fmt.Println("recorded exclusions (stated, not hidden):")
	for _, e := range excluded {
		fmt.Println(e)
	}
	fmt.Printf("full table: %s ; drift detail: %s\n", filepath.Join(*outDir, "results.tsv"), filepath.Join(*outDir, "drift-report.txt"))
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

var sanitizeRe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func sanitize(s string) string { return sanitizeRe.ReplaceAllString(s, "_") }
