#!/usr/bin/env bash
# lib.sh - per-mechanism hooks for run_trial.sh.
#
# STATUS: Kali-side. Syntax-checked in cloud only (bash -n); NOT executed (needs root/NIC/
# testbed). Two mechanisms (nd, nat64/dns64) are implemented as worked references so the
# pattern is concrete; every other mechanism's hook calls `not_impl`, which VOIDS the trial.
# That is deliberate: a missing oracle must fail loudly, never emit a fabricated pass.
#
# To add a mechanism, implement its branch in each of: collect_baseline, consequence_probe,
# start_capture (vantage), check_reaction, teardown. Keep each hook's output deterministic so
# baseline==re-baseline is a meaningful equality.

die()  { echo "FATAL: $*" >&2; exit 1; }
warn() { echo "WARN: $*" >&2; }
not_impl() { die "hook '${FUNCNAME[1]}' not implemented for mechanism '${1}' - implement it before measuring (do not fabricate a result)"; }

# emit_probe <file> <reaction> <consequence> <observed_class> <restored> <note>
# Values may be the literal JSON word null. This file is the ONLY input to eval_oracle.py.
emit_probe() {
    local f="$1"
    jq -n --argjson reaction "${2}" --argjson consequence "${3}" \
          --arg observed "${4}" --argjson restored "${5}" --arg note "${6}" \
          '{reaction:$reaction, consequence:$consequence,
            observed_class:(if $observed=="null" then null else $observed end),
            baseline_restored:$restored, note:$note}' >"$f"
}

observed_evidence_class() {  # map a vantage to the richest class it can yield
    case "$1" in
        attacker) echo attacker-observable ;;
        *)        echo lab-instrumented ;;
    esac
}

# --- baseline: a stable, comparable snapshot of victim state --------------------------------
collect_baseline() {
    local mech="$1" iface="$2"
    case "$mech" in
        nd) ip -6 neigh show dev "$iface"; ip -6 route show default ;;
        nat64|dns64) ip -6 route show; jool instance status 2>/dev/null || true ;;
        *) not_impl "$mech" ;;
    esac | sort
}

# --- positive control / consequence probe: exits 0 when the legit path WORKS ----------------
# run_trial treats "probe fails after attack" as the consequence having occurred.
consequence_probe() {
    local mech="$1" iface="$2"
    case "$mech" in
        nd)         ping6 -c1 -W2 -I "$iface" "${LAB_LEGIT_GW:?set LAB_LEGIT_GW}" ;;
        nat64|dns64) getent hosts "${LAB_IPV4ONLY_NAME:?set LAB_IPV4ONLY_NAME}" >/dev/null \
                        && curl -6 -s -o /dev/null --max-time 3 "http://${LAB_IPV4ONLY_NAME}/" ;;
        *) not_impl "$mech" ;;
    esac
}

# --- capture at the oracle's vantage; MUST set CAP_PID in the caller's scope -----------------
start_capture() {
    local vantage="$1" iface="$2" pcap="$3"
    command -v tcpdump >/dev/null || die "tcpdump required"
    tcpdump -i "$iface" -w "$pcap" -U >/dev/null 2>&1 &
    CAP_PID=$!
}

# --- stimulus: run the real module in ATTACK mode (NOT -dry-run), bounded --------------------
run_stimulus() {
    local module="$1" iface="$2" entry="$3"
    # entry carries the registry's declared shape; the invocation itself comes from the lab.
    # Here we only enforce a hard timeout so a trial cannot hang the batch.
    timeout "${LAB_TRIAL_TIMEOUT:-20}" \
        python -m ptjanus6 ${LAB_MODULE_ARGS:?set LAB_MODULE_ARGS to the module subcommand+flags}
}

# --- reaction: parse the capture for the registry's expected on-wire reaction ---------------
check_reaction() {
    local mech="$1" pcap="$2" entry="$3"
    command -v tshark >/dev/null || die "tshark required to score reaction"
    case "$mech" in
        nd)   tshark -r "$pcap" -Y 'icmpv6.type==134' -c1 2>/dev/null | grep -q . ;;  # rogue RA
        nat64|dns64)
              tshark -r "$pcap" -Y 'dns.flags.response==1 && dns.aaaa' -c1 2>/dev/null | grep -q . ;;
        *) not_impl "$mech" ;;
    esac
}

# --- teardown: undo the module AND return the mechanism to control state --------------------
teardown() {
    local mech="$1" iface="$2"
    # ptjanus6's own auto-undo kill-switch fires when the module process exits; this hook
    # restores VICTIM state the kill-switch does not own (caches, leases, conntrack).
    case "$mech" in
        nd) ip -6 neigh flush dev "$iface" || true ;;  # drop poisoned cache entries
        nat64|dns64) : ;;  # stateless here; resolver cache TTL handled by re-baseline wait
        *) not_impl "$mech" ;;
    esac
}
