#!/usr/bin/env bash
# traffic_gen.sh - uniform application-level consequence probe (Kali-side; bash -n only).
# N sequential app requests through the mechanism under test; prints "<http_code> <seconds>"
# per request, "FAIL" on error. The scorer compares the success rate / latency during the
# stimulus window against the baseline window. Fabricates nothing: each line is one real request.
set -uo pipefail
: "${LAB_IPV4ONLY_NAME:?set LAB_IPV4ONLY_NAME}"
for i in $(seq "${N:-20}"); do
    curl -6 -s -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 3 \
        "http://${LAB_IPV4ONLY_NAME}/probe?i=${i}" || echo "FAIL"
done
