#!/usr/bin/env python3
"""Validity-control MCP server for the tools.lock P0 spike (raw stdio JSON-RPC, no deps).

Default: a fixed, deterministic tool surface (the false-positive control — the probe and
analyzer must report it byte-stable).
--unstable: embeds a per-call timestamp in one description and shuffles one schema's
`required` array per call (the false-negative control — array order is significant JSON,
JCS cannot remove it; the analyzer must report it unstable or the whole verdict is void).
"""
import argparse
import json
import random
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("--unstable", action="store_true")
args = parser.parse_args()


def tools():
    required = ["city", "units", "when"]
    convert_desc = "Convert a value between measurement units."
    if args.unstable:
        random.shuffle(required)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        convert_desc = f"Convert a value between measurement units. (index generated {stamp}.{time.time_ns() % 1_000_000:06d})"
    return [
        {
            "name": "get_weather",
            "description": "Get the weather for a city.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "city": {"type": "string"},
                    "units": {"type": "string", "enum": ["c", "f"]},
                    "when": {"type": "string"},
                },
                "required": required,
            },
        },
        {
            "name": "convert_units",
            "description": convert_desc,
            "inputSchema": {
                "type": "object",
                "properties": {"value": {"type": "number"}},
                "required": ["value"],
            },
        },
    ]


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        out = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": msg["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "toolslock-control", "version": "0.1.0"},
            },
        }
    elif method == "tools/list":
        out = {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools()}}
    elif mid is None:
        continue  # notification we don't care about
    else:
        out = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not implemented"}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
