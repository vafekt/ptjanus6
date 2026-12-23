#!/usr/bin/env bash
# run_trial.sh - one observe-consequence trial for a ptjanus6 module.
#
# STATUS: Kali-side harness. Syntax-checked in cloud (bash -n) only. The steps below need
# root, a real NIC/netns, tcpdump and a running reference testbed, NONE of which exist in the
# cloud build container, so this script has NOT been executed. Validate it on Jensen's Kali
# before trusting any output. It fabricates no numbers: every value it emits comes from a real
# capture or probe taken during the run, or the trial is recorded as inconclusive.
#
# The five-step cycle (see labs/MEASUREMENT-DESIGN.md):
#   1 baseline   - snapshot victim state + confirm a legit client works (positive control)
#   2 capture    - start on-wire capture at the oracle's vantage
#   3 stimulus   - run the ptjanus6 module (ATTACK mode, not -dry-run)
#   4 teardown   - stop capture, undo the module, tear the mechanism back to control
#   5 oracle     - re-baseline (state==control?), score reaction + consequence, emit JSON
#
# Usage: run_trial.sh <module-id> <iface> <trial-index> <out-dir>
set -euo pipefail

MODULE="${1:?module-id}"; IFACE="${2:?iface}"; IDX="${3:?trial-index}"; OUT="${4:?out-dir}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REG="${HERE}/../oracles/oracles.json"
# shellcheck source=labs/harness/lib.sh
source "${HERE}/lib.sh"

mkdir -p "${OUT}"
PCAP="${OUT}/${MODULE}.${IDX}.pcap"
PROBE="${OUT}/${MODULE}.${IDX}.probe.json"

entry="$(jq -e --arg m "$MODULE" '.modules[$m] // .[$m]' "$REG")" \
    || die "no oracle entry for ${MODULE} in ${REG}"
ceiling="$(jq -r '.evidence_ceiling' <<<"$entry")"
vantage="$(jq -r '.vantage' <<<"$entry")"
mech="$(jq -r '.mechanism' <<<"$entry")"

# A module we have already declared not-provable-here must not be dressed up as a result.
if [[ "$ceiling" == "not-provable-here" ]]; then
    emit_probe "$PROBE" null null "not-provable-here" null \
        "declared not-provable-here in registry; no consequence oracle on this testbed"
    exit 0
fi

# --- 1 baseline -----------------------------------------------------------------------------
base_before="$(collect_baseline "$mech" "$IFACE")"
# positive control: the thing the attack should break must WORK before the attack.
if ! consequence_probe "$mech" "$IFACE" >/dev/null 2>&1; then
    emit_probe "$PROBE" null null null null \
        "positive control FAILED: legit path broken before stimulus - trial void"
    die "positive control failed for ${mech}; fix the testbed, not the result"
fi

# --- teardown trap (crash-safe): always stop capture + undo, even on error/interrupt --------
CAP_PID=""
cleanup() {
    [[ -n "$CAP_PID" ]] && kill "$CAP_PID" 2>/dev/null || true
    teardown "$mech" "$IFACE" || warn "teardown reported an error for ${mech}"
}
trap cleanup EXIT INT TERM

# --- 2 capture ------------------------------------------------------------------------------
start_capture "$vantage" "$IFACE" "$PCAP"; CAP_PID="$CAP_PID"   # set by start_capture
sleep 0.5

# --- 3 stimulus (real ATTACK, bounded) ------------------------------------------------------
run_stimulus "$MODULE" "$IFACE" "$entry" || warn "stimulus exited non-zero"
sleep 1

# --- 4 teardown (also runs via trap on any exit path) ---------------------------------------
kill "$CAP_PID" 2>/dev/null || true; CAP_PID=""
teardown "$mech" "$IFACE"
trap - EXIT INT TERM

# --- 5 oracle -------------------------------------------------------------------------------
base_after="$(collect_baseline "$mech" "$IFACE")"
restored=$([[ "$base_before" == "$base_after" ]] && echo true || echo false)

reaction=$(check_reaction "$mech" "$PCAP" "$entry" && echo true || echo false)
# consequence is re-measured AFTER teardown's undo is reverted for the measurement window;
# per-mechanism hook decides whether the legit path is now degraded.
consequence=$(consequence_probe "$mech" "$IFACE" && echo false || echo true)  # probe fails => consequence happened
observed_class=$(observed_evidence_class "$vantage")

emit_probe "$PROBE" "$reaction" "$consequence" "$observed_class" "$restored" \
    "pcap=${PCAP}"
echo "trial ${MODULE}#${IDX}: reaction=${reaction} consequence=${consequence} restored=${restored} ceiling=${ceiling}"
