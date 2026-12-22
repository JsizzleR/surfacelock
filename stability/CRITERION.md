# tools.lock P0 spike — pre-registered protocol and verdict criterion

Written and committed BEFORE the first probe (the rule: evidence criteria are fixed in
advance, never fitted to the data). What this gates: an MCP
tool-surface lockfile is only buildable if `tools/list` is byte-stable after RFC 8785
(JCS) canonicalization, because a high false-drift rate sinks `verify` as a CI verb.

## Question

After JCS canonicalization, how byte-stable is a real MCP server's `tools/list` surface
across repeated calls?

## Measurement protocol

- **Corpus:** target 30–50 real servers, mixed: hosted no-auth Streamable HTTP endpoints,
  plus popular open-source servers run locally at pinned exact versions
  (`npx pkg@X.Y.Z` / `uvx 'pkg==X.Y.Z'`). Every exclusion is recorded in `corpus.tsv`
  with its reason — OAuth-walled servers we cannot probe are a stated finding, not a gap
  to hide (no-silent-caps).
- **Calls:** 5 fully-paginated `tools/list` calls per server, EACH in a fresh session
  (fresh `initialize`; for stdio, a fresh process — this is what `lock` then `verify`
  looks like in real use, and it is the shape that can detect per-session variation).
  Passes 1–3 back-to-back; passes 4 and 5 each ≥5 minutes after the previous pass, so
  every server has spaced calls.
- **Hashes, per call:** for each tool, `h_desc = sha256(JCS(description))` (the raw JSON
  string token; `absent` sentinel if the field is missing), `h_schema =
  sha256(JCS(inputSchema))`, `h_tool = sha256(JCS(entire tool object))`. Whole-surface
  hash = sha256 over the name-sorted list of `name:h_tool` lines. Tool-list ORDER is
  therefore excluded from the surface hash by construction, but order changes are still
  recorded as an observation.
- **Raw captures** (every page of every call, verbatim, plus negotiated protocol version
  and timestamps) are retained under `captures/` so the verdict is re-derivable.
- **Freebie, bundled not expanded:** the protocol revision each server negotiates at
  `initialize` is recorded per server — first corpus data for the era-conformance half.

## Validity controls (verdict is VOID if either fails)

- `control-unstable`: a local stdio server, written for this spike, that embeds a
  timestamp in one tool description and randomizes one schema's `required`-array order
  per call (array order is significant JSON — JCS cannot remove it). The analyzer MUST
  flag it unstable. This is the false-negative control: without it, "everything is
  stable" is indistinguishable from a parser that compares nothing.
- `control-stable`: the same local server shape with a fixed surface. MUST be flagged
  stable (false-positive control: the pipeline itself must not inject drift).
- Controls are excluded from all corpus percentages.

## Denominator and validity floor

- A server enters the denominator iff it has ≥4 successful fully-paginated calls
  including ≥1 spaced call (pass 4 or 5). Servers failing transport/startup are excluded
  and listed with cause.
- ≥30 servers in the denominator → full verdict. 25–29 → verdict stated PROVISIONAL.
  <25 → UNDERPOWERED, no verdict; the spike reports what would be needed.

## Definitions

- A server is **byte-stable** iff all its successful calls yield an identical
  whole-surface hash.
- Every instability is classified by cause:
  (a) array-order variation beyond JCS reach (JCS sorts object members, never arrays);
  (b) embedded timestamps/dates;
  (c) dynamic enums or data-dependent schema/description content;
  (d) pagination nondeterminism (tool-set or page-split differences across calls);
  (e) per-session variation — the surface differs BY SESSION in a way consistent with
      audience-dependent serving (the cloaking-adjacent case: flagged LOUDLY, reported
      individually);
  (f) other/unclassified.
- A class has a **plausible normalization rule** iff a statable, content-preserving
  transform maps all observed variants to one canonical form without erasing real drift
  signal (e.g. "sort `required` arrays before hashing"; "strip field X, which carries a
  generation timestamp"). Class (e) and class (f) NEVER count as normalizable.

## Verdict criterion (pre-registered)

- **VIABLE-AS-IS:** ≥90% of denominator servers byte-stable post-JCS, AND every observed
  instability falls in a class with a plausible normalization rule.
- **NEEDS-NORMALIZATION-LAYER:** <90% byte-stable, AND servers whose instability has no
  plausible normalization rule are ≤10% of the denominator (those are documented as
  un-lockable). The deliverable then STATES the candidate rules; it does not build them.
- **REFUTED:** servers with irreducible instability — class (e), class (f), or any class
  for which no content-preserving rule exists — exceed 10% of the denominator.

Boundary note (fixed now, so it cannot be argued later): a server that is ≥90%-corpus
byte-stable but coexists with even one irreducibly-unstable server is still VIABLE-AS-IS
only if that server's instability is normalizable; otherwise the verdict drops to
NEEDS-NORMALIZATION-LAYER (if ≤10% irreducible) or REFUTED (if >10%).
