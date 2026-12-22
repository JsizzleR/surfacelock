# Tool-surface stability study

Would `surfacelock verify` raise false alarms? This is the measurement made before
surfacelock was built: is a server's `tools/list` answer the same bytes every time
you ask?

**Result: 44 of 44 servers were identical across five fresh sessions each**, about
11 minutes from first to last, 220 calls with no failures (2026-08-12).

## What it does not show

- **Not how often servers change over time.** Eleven minutes cannot measure that. The
  question was false alarms, not real changes.
- **35 of the 44 ran locally at an exact version pin**, so the same code answered each
  time. Nine were hosted endpoints, where the operator could have changed something.
- **No server that needs a login.** Linear, Notion, Sentry, Stripe and others are
  listed as exclusions in `corpus.tsv`, each with its reason.
- **No attack was found, and none was looked for.**

## Check it yourself

```sh
go build -o toolslock-probe .
./toolslock-probe analyze      # captures/pass{1..5} -> results/, prints the summary
git diff --exit-code results/  # the committed results regenerate exactly
python3 raw_check.py           # the same question before canonicalization
```

`sh run-passes.sh` repeats the measurement against live servers. It overwrites
`captures/`, takes about 25 minutes, needs `npx` and `uvx`, and downloads and runs
the third-party packages listed in `corpus.tsv`. No tool is ever called.

## Files

- `CRITERION.md`: the protocol and pass bar, written before the first probe
- `VERDICT.md`: the result against that bar
- `corpus.tsv`: the servers, two controls, and 12 exclusions. Every credential in it
  is a dummy that only lets a server start
- `control_server.py`: one server that must be reported stable, one that must not
- `captures/pass1` to `pass5`: the recorded answers, one file per server per pass.
  `pass0` is the discarded warm-up run; the three servers that failed in it are among
  the exclusions
- `results/`, `run-passes.log`: the analyzer's output and the run log
- `raw_check.py`: added for publication

## What changed for publication

The study was run in a private repository and copied here in December 2026.

- Session IDs issued by five hosted servers were removed from the captures.
- Internal ticket numbers, a private commit hash and mentions of a private project
  were removed from `CRITERION.md` and `VERDICT.md`. No threshold, definition or
  number was changed.
- This README replaces the internal one.

Two things you cannot check from here. The criterion was committed at 12:32 that
day, the warm-up run began at 12:41 and the first measured pass at 12:43. That history
is private, so the order rests on my word. And the recorder re-indented each page as it saved it, so
"identical before canonicalization" covers key order, array order and values, but not
whitespace or the escaping of `<`, `>` and `&`.

The descriptions and schemas in `captures/` belong to their servers' authors and are
reproduced as measurement evidence.

This directory is its own Go module, so `go install` of surfacelock does not download it.
