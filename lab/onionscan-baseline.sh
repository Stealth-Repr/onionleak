#!/bin/sh
# Baseline (proposal step 2): build upstream OnionScan in a Go container and run it on a lab address.
# Expected: it rejects the 56-character v3 address (issues #157/#177). Record the output for the report.
# Usage: ./onionscan-baseline.sh <v3-address>.onion
set -e
ADDR="${1:?usage: $0 <v3-address>.onion}"
docker run --rm --network host golang:1.7 sh -c \
  "go get github.com/s-rah/onionscan && go install github.com/s-rah/onionscan && \
   onionscan --torProxyAddress=127.0.0.1:9050 --jsonReport=false $ADDR" 2>&1 | tee onionscan-baseline.log
