#!/bin/sh
# Write targets.txt ("<address>.onion <label>") from the running lab. Run from the lab/ directory.
: > targets.txt.tmp
for s in svc-apache-leaky svc-nginx-leaky svc-hardened; do
  addr=$(docker compose exec -T tor cat /var/lib/tor/hs/$s/hostname 2>/dev/null)
  addr=$(printf '%s' "$addr" | tr -d '\r\n ')
  case "$addr" in
    *.onion) echo "$addr $s" >> targets.txt.tmp ;;
    *) echo "could not read the address of $s (is the lab up and Tor finished starting? docker access?)" >&2
       rm -f targets.txt.tmp; exit 1 ;;
  esac
done
mv targets.txt.tmp targets.txt
cat targets.txt
