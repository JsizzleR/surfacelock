#!/bin/sh
# tools.lock P0 measured run — passes 1-3 back-to-back, passes 4 and 5 each >=5 minutes
# after the previous pass, per the pre-registered protocol in CRITERION.md.
set -eu
cd "$(dirname "$0")"
mkdir -p /private/tmp/toolslock-fsroot /private/tmp/toolslock-arxiv
go build -o toolslock-probe .
for p in 1 2 3; do
  ./toolslock-probe probe -pass "$p" -timeout 240s -concurrency 4
done
sleep 330
./toolslock-probe probe -pass 4 -timeout 240s -concurrency 4
sleep 330
./toolslock-probe probe -pass 5 -timeout 240s -concurrency 4
echo "run-passes: all five passes complete"
