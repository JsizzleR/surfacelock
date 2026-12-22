#!/usr/bin/env python3
"""Check stability BEFORE canonicalization, from the captures in this directory.

analyze.go hashes tools after RFC 8785. This compares each server's recorded
tools/list pages as text across the five measured passes, with no
canonicalization, so object key order, array order and number spelling all count.

Limit: the recorder wrote pages through Go's json.MarshalIndent, which re-indents
them and spells <, >, &, U+2028 and U+2029 as \\u escapes. A difference in
whitespace alone, or in how those characters were escaped, is not visible here.

Exits 0 only if every corpus server and control-stable is identical across all
five passes and control-unstable is not.
"""
import collections
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent / "captures"
seen = collections.defaultdict(list)
for n in range(1, 6):
    for path in sorted((ROOT / f"pass{n}").glob("*.json")):
        text = path.read_text(encoding="utf-8")
        start = text.index('\n "pages": [')
        end = text.rindex('\n "tool_count": ')
        seen[json.loads(text)["id"]].append(
            hashlib.sha256(text[start:end].encode()).hexdigest())

corpus = {k: v for k, v in seen.items() if not k.startswith("control-")}
same = [k for k, v in corpus.items() if len(v) == 5 and len(set(v)) == 1]
stable_ok = len(seen["control-stable"]) == 5 and len(set(seen["control-stable"])) == 1
unstable_ok = len(set(seen["control-unstable"])) > 1
print(f"corpus servers identical before canonicalization: {len(same)} of {len(corpus)}")
print(f"control-stable identical: {stable_ok}   control-unstable differs: {unstable_ok}")
for k in sorted(set(corpus) - set(same)):
    print("DIFFERS OR INCOMPLETE:", k)
sys.exit(0 if len(corpus) and len(same) == len(corpus) and stable_ok and unstable_ok else 1)
