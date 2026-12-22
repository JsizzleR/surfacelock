# tools.lock P0 spike — verdict against the pre-registered criterion

**Date:** 2026-08-12 · **Criterion:** `CRITERION.md`, committed BEFORE the
first probe · **Raw evidence:** `captures/pass{1..5}/`, `results/results.tsv`,
`results/drift-report.txt`, `run-passes.log`

## VERDICT: VIABLE-AS-IS

Per the pre-registered thresholds: **44 of 44 denominator servers (100%) are byte-stable
post-JCS** across 5 fully-paginated `tools/list` calls each (fresh session per call;
passes 1–3 back-to-back, passes 4 and 5 each ≥5 minutes later — first-to-last spacing
~11 minutes). ≥90% was the VIABLE-AS-IS floor; there were ZERO instabilities to classify,
so the "every instability normalizable" conjunct is vacuously satisfied. The denominator
(44) clears the ≥30 full-verdict floor. **No normalization layer is needed; no candidate
normalization rules are proposed because nothing observed requires one.**

Validity controls (verdict would be VOID otherwise) — both fired correctly through the
REAL pipeline:
- `control-unstable` (planted timestamp in a description + shuffled `required` array):
  flagged unstable in **all 5 passes** (5 distinct surfaces), auto-classified into exactly
  its two planted classes — description/timestamp (class b) and schema/array-order-only
  (class a). This is the false-negative control: "everything is stable" is not a vacuous
  comparison.
- `control-stable`: byte-stable, so the pipeline itself injects no drift.

## The stronger, unasked-for finding

**All 44 servers are byte-stable BEFORE canonicalization** — raw `tools/list` page bytes
are identical across passes (measured; only `control-unstable` differs raw). In this
corpus JCS never had to repair server-side nondeterminism. Stability is a property of the
serving stacks: tool surfaces are static data, and the dominant SDKs serialize
deterministically. The JCS layer's value in tools.lock is therefore **cross-representation
robustness** (JSON key order is not contractual; a lockfile hash must survive re-serialization
by proxies, SDK upgrades, and the in-band client path re-emitting the object), not
repairing observed server flakiness. That makes `verify`'s false-positive story stronger
than the design dared assume.

## Corpus

44 probeable servers (9 hosted no-auth Streamable HTTP, 23 npm at exact pins, 12 PyPI at
exact pins), 220 measured calls, all 220 OK; per-server table in `results/results.tsv`.
12 exclusions recorded in `corpus.tsv`, each with a measured reason. Stated bounds, per
the no-silent-caps rule:

- **The auth-walled hosted tier is unmeasured**: Linear, Notion, Sentry, GitHub Copilot,
  Stripe, Cloudflare bindings (all verified 401 on 2026-08-12), plus Semgrep and
  Globalping, which were keyless earlier in their lives and have GONE auth-walled. If
  enterprise servers behave differently, this spike cannot see it; an OAuth-capable probe
  is future work for the era-conformance harness, not a blocker for the build.
- **Short-horizon measurement**: ~11 minutes first-to-last. Slow drift (a server updated
  next week) is not noise to this design — it is exactly the signal tools.lock exists to
  surface, so it does not belong in the false-drift denominator.
- **Per-session variation (the cloaking-adjacent class) was not observed**, but no corpus
  member personalizes its surface; the in-band-verification design call stands on the
  threat model, not on this measurement.
- **SDK homogeneity is real**: 30/44 negotiate `2025-11-25`, i.e. recent official SDKs.
  Stability may substantially be an SDK property — acceptable for the design, since
  SDK-built servers are the ecosystem's overwhelming default.

## Era-conformance freebie (first corpus data for that half)

Negotiated protocol revision when offered `2026-07-28`:

| revision | servers |
|---|---|
| 2025-11-25 | 30 |
| 2024-11-05 | 10 |
| 2025-06-18 | 2 |
| 2025-03-26 | 2 |

**Zero of 44 real servers negotiated `2026-07-28`.** The era tag in the lockfile format starts life doing real
work: a corpus locked today is a `2025-11-25`-era corpus.

## Bundled corpus facts (measured in passing, kept because they'd be re-derived)

- `mcp` (Python SDK) **2.0.0 renamed `McpError`** and breaks every pre-2.0 server at
  import when the SDK resolves unpinned; the spike pins `--with 'mcp<2'` on all uvx rows.
  A tools.lock probe that launches pinned servers must treat the SDK as part of the pin.
- `remote.mcpservers.org` no longer resolves; hosted MCP endpoints are mortal — another
  argument for the lockfile artifact outliving the endpoint.
- `@modelcontextprotocol/server-redis` connects eagerly at startup (5 retries, then
  exit) — tools/list is unreachable without live backing state; a deploy-time attestor
  handles this class naturally, a bare CLI `lock` does not.
