#!/usr/bin/env python3
"""DS-Lite AFTR management-plane SNMP agent (IPv6/UDP 161), INDEPENDENT lab code.

WHY A SCRIPTED RESPONDER (not net-snmp):
  net-snmp's snmpd cannot serve the RFC 7870 DS-Lite MIB (1.3.6.1.2.1.240.1) or a live,
  per-flow NAT session table (1.3.6.1.2.1.123.1.9) without writing and compiling a custom
  AgentX subagent, far more moving parts than this lab needs, and it still would not derive
  its rows from the kernel's conntrack table on demand. So this is a small socket agent that
  speaks just enough SNMPv2c (GET / GETBULK / SET) to be driven by ptjanus6's snmp-* modules.
  It uses scapy's SNMP ASN.1/BER layer ONLY to encode/decode the wire format (the same layer
  the attacker uses, so the two are guaranteed to interoperate). It does NOT import ptjanus6.

LIVE STATE (nothing hardcoded about subscribers):
  Every table row is rebuilt FROM THE AFTR'S OWN KERNEL on each request:
    * `ip -6 tunnel show`  -> the softwire(s): outer IPv6 local/remote (the B4 endpoints).
    * `conntrack -L`       -> every active CGN NAT44 binding: inner private src+port,
                              external (CGN public) src+port, and the destination.
  Each conntrack binding whose inner source falls in a softwire's customer space is joined to
  that softwire's B4 outer IPv6, so a walk leaks the REAL subscriber map, not a fixture.

SERVED SUBTREES:
  sysDescr.0            1.3.6.1.2.1.1.1.0      (built from `uname` + live softwire count)
  sysObjectID.0         1.3.6.1.2.1.1.2.0
  DS-Lite bind table    1.3.6.1.2.1.240.1.2.<col>.<row>   (RFC 7870 dsliteMIBObjects subtree)
  NAT session table     1.3.6.1.2.1.123.1.9.1.<col>.<row> (RFC 4008 natSessionTable)
  ifAdminStatus         1.3.6.1.2.1.2.2.1.7.<ifIndex>     (WRITABLE; wired to a real netdev)

COMMUNITIES / AUTHORISATION:
  public   -> read-only  : GET / GETBULK answered; SET refused with error-status 17 (notWritable).
  private  -> read-write : GET / GETBULK answered; SET accepted (error-status 0) AND executed.
  anything else          : dropped (no response), like a real agent with an unknown community.

REAL SET CONSEQUENCE:
  ifAdminStatus.<ifIndex> maps to a real interface (default ifIndex 2 -> the AFTR softwire
  `aftr0`). A private-community SET of value 2 runs `ip link set <dev> down` on the AFTR, so a
  dependent B4->server ping over the softwire then fails. GET of the same object afterwards
  reflects the live admin state, so the leaked/served state genuinely changed. value 1 -> up.

Usage:  aftr_snmp_agent.py [--listen ::] [--port 161]
                           [--admin-ifindex 2 --admin-if aftr0]
                           [--customer-net 192.168.1.0/24] [--verbose]
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import socket
import subprocess
import sys
import time

from scapy.asn1.asn1 import ASN1_INTEGER, ASN1_OID, ASN1_STRING
from scapy.layers.snmp import (
    SNMP,
    SNMPbulk,
    SNMPget,
    SNMPnext,
    SNMPresponse,
    SNMPset,
    SNMPvarbind,
)

# ---- OID roots (mirrors ptjanus6/plugins/snmp/_snmp.py so the two interoperate) ----------
OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSOBJECTID = "1.3.6.1.2.1.1.2.0"
DSLITE_BIND_TABLE = "1.3.6.1.2.1.240.1.2"      # dsliteMIBObjects subtree, per-subscriber bind
NAT_SESSION_ENTRY = "1.3.6.1.2.1.123.1.9.1"    # natSessionTable natSessionEntry
IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"        # IF-MIB ifAdminStatus.<ifIndex>

# SNMPv2c error-status values we use.
ERR_NO_ERROR = 0
ERR_NOT_WRITABLE = 17

VERBOSE = False


def log(*a):
    print("[aftr-snmp]", *a, file=sys.stderr, flush=True)


def vlog(*a):
    if VERBOSE:
        log(*a)


def sh(cmd: str) -> str:
    """Run a shell command on the AFTR, return stdout (empty on failure)."""
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=5).stdout
    except Exception as exc:  # noqa: BLE001
        vlog("cmd failed:", cmd, exc)
        return ""


# --------------------------------------------------------------------------- live kernel state
def read_softwires() -> list[dict]:
    """Every ipip6 softwire from `ip -6 tunnel show`: {dev, local, remote}."""
    out = sh("ip -6 tunnel show")
    wires = []
    for line in out.splitlines():
        # e.g. "aftr0: ipv6/ip remote 2001:db8:a::2 local 2001:db8:a::1 ..."
        m_dev = re.match(r"^(\S+):", line)
        m_rem = re.search(r"remote ([0-9a-fA-F:]+)", line)
        m_loc = re.search(r"local ([0-9a-fA-F:]+)", line)
        if not (m_dev and m_rem and ("ip6" in line or "ipv6" in line)):
            continue
        dev = m_dev.group(1).rstrip(":")
        remote = m_rem.group(1)
        # Skip the kernel's default catch-all fallback tunnel (ip6tnl0, remote ::/any): it is
        # not a provisioned subscriber softwire, just the device the ipip6 module always creates.
        if dev == "ip6tnl0" or remote in ("::", "::0", "any", "0.0.0.0"):
            continue
        wires.append({"dev": dev, "remote": remote,
                      "local": m_loc.group(1) if m_loc else "?"})
    return wires


_CT_FIELD = re.compile(r"(src|dst|sport|dport)=(\S+)")


def read_conntrack() -> list[dict]:
    """Every active NAT binding from `conntrack -L`.

    conntrack prints TWO tuples per entry: the ORIGINAL (inner private src/dst/ports) and the
    REPLY (reply src = the destination, reply dst = the CGN public address, reply dport = the
    external port the CGN allocated). We join them into one flat binding."""
    out = sh("conntrack -L 2>/dev/null")
    binds = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        proto = parts[0] if parts[0] in ("tcp", "udp", "icmp", "icmpv6") else None
        if proto is None:
            continue
        # Collect the two src=/dst=/sport=/dport= groups in order of appearance.
        orig, reply = {}, {}
        for key, val in _CT_FIELD.findall(line):
            tgt = orig if key not in orig else reply
            tgt[key] = val
        if "src" not in orig or "dst" not in orig:
            continue
        binds.append({
            "proto": proto,
            "inner_src": orig.get("src", "?"),
            "inner_dst": orig.get("dst", "?"),
            "inner_sport": orig.get("sport", "0"),
            "inner_dport": orig.get("dport", "0"),
            # reply tuple: reply.dst == CGN public addr, reply.dport == external (mapped) port
            "ext_addr": reply.get("dst", orig.get("dst", "?")),
            "ext_port": reply.get("dport", orig.get("sport", "0")),
        })
    return binds


def match_softwire(inner_src: str, softwires: list[dict], customer_net) -> str:
    """Join an inner private source to the B4 outer IPv6 that owns it. With one softwire (the
    common DS-Lite lab case) that is unambiguous; with several we fall back to the first whose
    customer space the source sits in, else '-'."""
    try:
        ip = ipaddress.ip_address(inner_src)
        in_cust = customer_net is None or ip in customer_net
    except ValueError:
        in_cust = False
    if in_cust and softwires:
        return softwires[0]["remote"]
    return softwires[0]["remote"] if len(softwires) == 1 else "-"


# --------------------------------------------------------------------------- MIB construction
def build_mib(args) -> dict:
    """Return an ordered {oid_tuple: ASN1 value} map built fresh from live kernel state."""
    softwires = read_softwires()
    binds = read_conntrack()
    kernel = sh("uname -sr").strip() or "Linux"

    mib: dict[tuple, object] = {}

    def put(oid: str, value):
        mib[tuple(int(x) for x in oid.split("."))] = value

    # ---- system group
    desc = (f"ptjanus6 DS-Lite AFTR (RFC 6333 softwire concentrator + CGN NAT44) on {kernel}; "
            f"{len(softwires)} active softwire(s), {len(binds)} CGN NAT binding(s)")
    put(OID_SYSDESCR, ASN1_STRING(desc.encode()))
    put(OID_SYSOBJECTID, ASN1_OID("1.3.6.1.4.1.99999.6333"))  # lab enterprise OID

    # ---- DS-Lite bind table (RFC 7870 dsliteMIBObjects subtree): one row per live binding.
    # columns: 1 b4-outer-v6  2 inner-v4  3 proto  4 inner-port  5 cgn-ext-v4  6 ext-port  7 dst-v4
    for row, b in enumerate(binds, start=1):
        b4 = match_softwire(b["inner_src"], softwires, args._customer_net)
        put(f"{DSLITE_BIND_TABLE}.1.{row}", ASN1_STRING(b4.encode()))
        put(f"{DSLITE_BIND_TABLE}.2.{row}", ASN1_STRING(b["inner_src"].encode()))
        put(f"{DSLITE_BIND_TABLE}.3.{row}", ASN1_STRING(b["proto"].encode()))
        put(f"{DSLITE_BIND_TABLE}.4.{row}", ASN1_INTEGER(int(b["inner_sport"])))
        put(f"{DSLITE_BIND_TABLE}.5.{row}", ASN1_STRING(b["ext_addr"].encode()))
        put(f"{DSLITE_BIND_TABLE}.6.{row}", ASN1_INTEGER(int(b["ext_port"])))
        put(f"{DSLITE_BIND_TABLE}.7.{row}", ASN1_STRING(b["inner_dst"].encode()))

    # ---- NAT session table (RFC 4008 natSessionTable): one row per live binding.
    # columns: 1 priv-src-v4  2 priv-src-port  3 pub-src-v4  4 pub-src-port  5 dst-v4  6 proto
    for row, b in enumerate(binds, start=1):
        put(f"{NAT_SESSION_ENTRY}.1.{row}", ASN1_STRING(b["inner_src"].encode()))
        put(f"{NAT_SESSION_ENTRY}.2.{row}", ASN1_INTEGER(int(b["inner_sport"])))
        put(f"{NAT_SESSION_ENTRY}.3.{row}", ASN1_STRING(b["ext_addr"].encode()))
        put(f"{NAT_SESSION_ENTRY}.4.{row}", ASN1_INTEGER(int(b["ext_port"])))
        put(f"{NAT_SESSION_ENTRY}.5.{row}", ASN1_STRING(b["inner_dst"].encode()))
        put(f"{NAT_SESSION_ENTRY}.6.{row}", ASN1_STRING(b["proto"].encode()))

    # ---- ifAdminStatus for the wired interface: reflect the LIVE admin state of the netdev.
    put(f"{IF_ADMIN_STATUS}.{args.admin_ifindex}", ASN1_INTEGER(live_admin_status(args.admin_if)))
    return mib


def live_admin_status(dev: str) -> int:
    """IF-MIB ifAdminStatus for a real netdev: 1 (up) if the kernel has it administratively up,
    else 2 (down). Read live so a SET that ran `ip link set ... down` is reflected on the next GET."""
    out = sh(f"ip link show {dev} 2>/dev/null")
    # The admin flag is the "UP" token in the <...> flag list (NO-CARRIER etc. are separate).
    m = re.search(r"<([^>]*)>", out)
    flags = m.group(1).split(",") if m else []
    return 1 if "UP" in flags else 2


# --------------------------------------------------------------------------- SNMP request handling
def oid_str(t: tuple) -> str:
    return ".".join(str(x) for x in t)


def handle_get(mib, pdu) -> list:
    """Exact-match GET: one varbind per requested OID (noSuchObject value if absent)."""
    out = []
    for vb in pdu.varbindlist or []:
        key = tuple(int(x) for x in vb.oid.val.split("."))
        if key in mib:
            out.append(SNMPvarbind(oid=ASN1_OID(oid_str(key)), value=mib[key]))
        else:
            out.append(SNMPvarbind(oid=ASN1_OID(oid_str(key)), value=ASN1_STRING(b"")))
    return out


def handle_bulk(mib, pdu) -> list:
    """GETBULK: for each requested root, return the next OIDs (lexicographic) under it, up to
    max_repetitions. A single-root walk of a table thus returns the whole table in one reply."""
    max_rep = int(getattr(pdu.max_repetitions, "val", 40)) or 40
    ordered = sorted(mib.keys())
    out = []
    for vb in pdu.varbindlist or []:
        root = tuple(int(x) for x in vb.oid.val.split("."))
        nxt = [k for k in ordered if k > root and k[:len(root)] == root]
        for key in nxt[:max_rep]:
            out.append(SNMPvarbind(oid=ASN1_OID(oid_str(key)), value=mib[key]))
    return out


def handle_set(args, community, pdu) -> int:
    """Apply a SET. Returns the SNMP error-status. Only the `private` (RW) community may write;
    `public` (RO) is refused with notWritable(17). A write to ifAdminStatus.<admin_ifindex>
    really flips the mapped netdev up/down on the AFTR."""
    if community != args.rw_community:
        log(f"SET refused: community {community!r} is read-only")
        return ERR_NOT_WRITABLE
    for vb in pdu.varbindlist or []:
        oid = vb.oid.val
        val = getattr(vb.value, "val", vb.value)
        if oid == f"{IF_ADMIN_STATUS}.{args.admin_ifindex}":
            want = int(val)
            action = "up" if want == 1 else "down"
            sh(f"ip link set {args.admin_if} {action}")
            now = live_admin_status(args.admin_if)
            log(f"SET ifAdminStatus.{args.admin_ifindex} = {want} -> `ip link set "
                f"{args.admin_if} {action}` ; live admin state now {now}")
        else:
            log(f"SET accepted for {oid} = {val!r} (recorded; no datapath binding)")
    return ERR_NO_ERROR


def process(args, data: bytes):
    """Parse one SNMP datagram, dispatch, and return the response bytes (or None to drop)."""
    try:
        msg = SNMP(data)
    except Exception as exc:  # noqa: BLE001
        vlog("unparseable datagram dropped:", exc)
        return None
    community = msg.community.val
    if isinstance(community, bytes):
        community = community.decode("utf-8", "replace")
    if community not in (args.ro_community, args.rw_community):
        vlog(f"unknown community {community!r}: dropping (no response)")
        return None

    pdu = msg.PDU
    req_id = getattr(pdu.id, "val", 0)
    error = ERR_NO_ERROR

    if isinstance(pdu, (SNMPget, SNMPnext)):
        mib = build_mib(args)
        vbs = handle_get(mib, pdu)
        vlog(f"GET community={community} -> {len(vbs)} varbind(s)")
    elif isinstance(pdu, SNMPbulk):
        mib = build_mib(args)
        vbs = handle_bulk(mib, pdu)
        vlog(f"GETBULK community={community} root(s)="
             f"{[v.oid.val for v in (pdu.varbindlist or [])]} -> {len(vbs)} row(s)")
    elif isinstance(pdu, SNMPset):
        error = handle_set(args, community, pdu)
        # Echo the request varbinds back (as a real agent does on a response).
        vbs = [SNMPvarbind(oid=ASN1_OID(vb.oid.val), value=vb.value)
               for vb in (pdu.varbindlist or [])]
    else:
        vlog("unsupported PDU type dropped:", type(pdu).__name__)
        return None

    resp = SNMP(version=msg.version.val, community=community,
                PDU=SNMPresponse(id=req_id, error=error, error_index=0, varbindlist=vbs))
    return bytes(resp)


# --------------------------------------------------------------------------- main loop
def main() -> int:
    global VERBOSE
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="::", help="bind address")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--ro-community", default="public")
    ap.add_argument("--rw-community", default="private")
    ap.add_argument("--admin-ifindex", type=int, default=2,
                    help="ifIndex that ifAdminStatus writes map to")
    ap.add_argument("--admin-if", default="aftr0",
                    help="real netdev the writable ifAdminStatus is wired to")
    ap.add_argument("--customer-net", default="192.168.1.0/24")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    VERBOSE = args.verbose
    try:
        args._customer_net = ipaddress.ip_network(args.customer_net, strict=False)
    except ValueError:
        args._customer_net = None

    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.listen, args.port))
    log(f"listening on [{args.listen}]:{args.port} (pid {os.getpid()}); "
        f"RO={args.ro_community} RW={args.rw_community}; "
        f"ifAdminStatus.{args.admin_ifindex} -> {args.admin_if}")

    while True:
        try:
            data, addr = sock.recvfrom(65535)
        except KeyboardInterrupt:
            break
        except Exception as exc:  # noqa: BLE001
            vlog("recv error:", exc)
            continue
        reply = process(args, data)
        if reply is not None:
            try:
                sock.sendto(reply, addr)
                vlog(f"replied {len(reply)} bytes to {addr[0]}%{addr[3] if len(addr) > 3 else ''}:{addr[1]}")
            except Exception as exc:  # noqa: BLE001
                vlog("send error:", exc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
