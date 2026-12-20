#!/usr/bin/env bash
# One-shot: build + publish the lab, baseline, scan, fix, re-scan, build the final report.
# Run from anywhere:  bash ~/onionleak/scripts/run_lab.sh    (needs Docker access and Tor running)
# Safe to re-run: each step is idempotent. Stop the lab afterwards with:  cd lab && docker compose down
set -uo pipefail
cd "$(dirname "$0")/.."
. .venv/bin/activate
EV=docs/evidence; mkdir -p "$EV"

step() { printf '\n\033[1;35m== %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31mERROR: %s\033[0m\n' "$*"; exit 1; }

step "0. pre-flight"
docker info >/dev/null 2>&1 || die "no access to Docker. Run 'newgrp docker' (or log out/in), then re-run this script."
onionleak check-tor || die "Tor SOCKS proxy not running: sudo systemctl start tor"

step "1. build and start the lab (retries if the network drops)"
for i in 1 2 3 4; do
  (cd lab && docker compose up -d --build) && break
  echo "build failed (attempt $i), retrying in 15 s..."; sleep 15
  [ "$i" = 4 ] && die "lab did not build; check your connection and re-run"
done
docker compose -f lab/docker-compose.yml ps

step "2. wait for Tor to bootstrap and publish the three descriptors"
for i in $(seq 1 60); do
  docker compose -f lab/docker-compose.yml logs tor 2>&1 | grep -q "Bootstrapped 100%" && break; sleep 5
done
if ! docker compose -f lab/docker-compose.yml ps tor --status running -q | grep -q .; then
  docker compose -f lab/docker-compose.yml logs tor | tail -15; die "the tor container is not running (see log above)"
fi
echo "bootstrapped; waiting 90 s for the hidden-service descriptors to propagate"
sleep 90
docker compose -f lab/docker-compose.yml logs tor > "$EV/tor.log" 2>&1
grep -E "Bootstrapped 100|error|warn" "$EV/tor.log" | tail -3
(cd lab && ./get-addresses.sh) || die "could not read the onion addresses"
[ -s lab/targets.txt ] || die "lab/targets.txt is empty"

step "3. OnionScan baseline (expected to FAIL on v3)"
(cd lab && ./onionscan-baseline.sh "$(head -1 targets.txt | cut -d' ' -f1)") || true
[ -f lab/onionscan-baseline.log ] && cp lab/onionscan-baseline.log "$EV/"

step "4. OnionLeak scan with evaluation"
onionleak scan -f lab/targets.txt --truth lab/ground_truth.json --cve --history-file "$EV/history.jsonl" \
  -o report --timeout 60 --retries 4 \
  --save-terminal "$EV/scan-terminal.html" || echo "(scan exit code $?)"
[ -f report.json ] || die "scan produced no report.json"

step "5. apply the operator's fixes, then re-scan"
(cd lab && ./fix.sh all)
sleep 5
onionleak scan -f lab/targets.txt --baseline report.json --cve --history-file "$EV/history.jsonl" \
  -o after -q --timeout 60 --retries 4 \
  --save-terminal "$EV/rescan-terminal.html" || echo "(scan exit code $?)"

step "6. build the final report"
python docs/build_report.py --report report.json --after after.json \
  --terminal "$EV/scan-terminal.html" --terminal-after "$EV/rescan-terminal.html" \
  --history-file "$EV/history.jsonl" \
  --mode docker ${TEAM:+--team "$TEAM"}
echo; echo "Done: docs/OnionLeak_Final_Report.pdf"
echo "Still to add yourself: docs/evidence/phone.png (phone photo), then re-run the last command in step 6."
echo "Unpublish the lab when finished: (cd lab && docker compose down)"
