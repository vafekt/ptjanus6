#!/usr/bin/env python3
"""NAT64 translator management-plane SNMP agent (IPv6/UDP 161), INDEPENDENT lab code.

Serves live kernel state from the tayga + iptables MASQUERADE NAT64 node without importing
ptjanus6:
  * sysDescr.0 / sysObjectID.0  (1.3.6.1.2.1.1.1.0 / .2.0)
  * NAT-MIB natSessionTable     (1.3.6.1.2.1.123.1.9.1.<col>.<row>, RFC 4008)
  * NATV2-MIB natv2MIBObjects   (1.3.6.1.2.1.234.1.4.1.<col>.<row>, RFC 7659)
  * ifAdminStatus.<ifIndex>     (1.3.6.1.2.1.2.2.1.7.<ifIndex>, wired to `nat64` TUN)

Communities:
  public  -> read-only  (SET refused with error-status 17 notWritable)
  private -> read-write (SET flips `ip link set nat64 up/down`)
  others  -> dropped silently
"""
from __future__ import annotations

import argparse
import os
import re
import socket
import subprocess
import sys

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

OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSOBJECTID = "1.3.6.1.2.1.1.2.0"
NAT_SESSION_ENTRY = "1.3.6.1.2.1.123.1.9.1"
NATV2_SESSION_ENTRY = "1.3.6.1.2.1.234.1.4.1"
IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"

ERR_NO_ERROR = 0
ERR_NOT_WRITABLE = 17
VERBOSE = False


def log(*a):
    print("[nat64-snmp]", *a, file=sys.stderr, flush=True)


def vlog(*a):
    if VERBOSE:
        log(*a)


def sh(cmd: str) -> str:
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5).stdout
    except Exception as exc:  # noqa: BLE001
        vlog("cmd failed:", cmd, exc)
        return ""


_CT_FIELD = re.compile(r"(src|dst|sport|dport)=(\S+)")


def read_conntrack() -> list[dict]:
    """Read live IPv4 NAT bindings from `conntrack -L -f ipv4`."""
    out = sh("conntrack -L -f ipv4 2>/dev/null")
    binds = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        proto = parts[0] if parts[0] in ("tcp", "udp", "icmp") else None
        if proto is None:
            continue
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
            "ext_addr": reply.get("dst", orig.get("dst", "?")),
            "ext_port": reply.get("dport", orig.get("sport", "0")),
        })
    return binds


def read_tayga_map(path: str = "/var/spool/tayga/dynamic.map") -> dict[str, str]:
    """Map tayga dynamic-pool IPv4 -> subscriber IPv6 if present on disk."""
    mapping: dict[str, str] = {}
    if not os.path.exists(path):
        return mapping
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                toks = line.strip().split()
                if len(toks) >= 2 and not toks[0].startswith("#"):
                    mapping[toks[0]] = toks[1]
    except OSError:
        pass
    return mapping


def live_admin_status(dev: str) -> int:
    out = sh(f"ip link show {dev} 2>/dev/null")
    m = re.search(r"<([^>]*)>", out)
    flags = m.group(1).split(",") if m else []
    return 1 if "UP" in flags else 2


def build_mib(args) -> dict:
    binds = read_conntrack()
    tayga_map = read_tayga_map()
    kernel = sh("uname -sr").strip() or "Linux"
    mib: dict[tuple, object] = {}

    def put(oid: str, value):
        mib[tuple(int(x) for x in oid.split("."))] = value

    desc = (
        f"ptjanus6 NAT64 translator (tayga SIIT + CGN NAT44) on {kernel}; "
        f"{len(binds)} live NAT44 binding(s)"
    )
    put(OID_SYSDESCR, ASN1_STRING(desc.encode()))
    put(OID_SYSOBJECTID, ASN1_OID("1.3.6.1.4.1.99999.6146"))

    # Legacy NAT-MIB (RFC 4008) natSessionEntry
    for row, b in enumerate(binds, start=1):
        put(f"{NAT_SESSION_ENTRY}.1.{row}", ASN1_STRING(b["inner_src"].encode()))
        put(f"{NAT_SESSION_ENTRY}.2.{row}", ASN1_INTEGER(int(b["inner_sport"])))
        put(f"{NAT_SESSION_ENTRY}.3.{row}", ASN1_STRING(b["ext_addr"].encode()))
        put(f"{NAT_SESSION_ENTRY}.4.{row}", ASN1_INTEGER(int(b["ext_port"])))
        put(f"{NAT_SESSION_ENTRY}.5.{row}", ASN1_STRING(b["inner_dst"].encode()))
        put(f"{NAT_SESSION_ENTRY}.6.{row}", ASN1_STRING(b["proto"].encode()))

    # NATV2-MIB (RFC 7659) natv2MIBObjects session table
    for row, b in enumerate(binds, start=1):
        sub_v6 = tayga_map.get(b["inner_src"], "-")
        put(f"{NATV2_SESSION_ENTRY}.1.{row}", ASN1_STRING(sub_v6.encode()))
        put(f"{NATV2_SESSION_ENTRY}.2.{row}", ASN1_STRING(b["inner_src"].encode()))
        put(f"{NATV2_SESSION_ENTRY}.3.{row}", ASN1_INTEGER(int(b["inner_sport"])))
        put(f"{NATV2_SESSION_ENTRY}.4.{row}", ASN1_STRING(b["ext_addr"].encode()))
        put(f"{NATV2_SESSION_ENTRY}.5.{row}", ASN1_INTEGER(int(b["ext_port"])))
        put(f"{NATV2_SESSION_ENTRY}.6.{row}", ASN1_STRING(b["inner_dst"].encode()))
        put(f"{NATV2_SESSION_ENTRY}.7.{row}", ASN1_STRING(b["proto"].encode()))

    put(f"{IF_ADMIN_STATUS}.{args.admin_ifindex}", ASN1_INTEGER(live_admin_status(args.admin_if)))
    return mib


def oid_str(t: tuple) -> str:
    return ".".join(str(x) for x in t)


def handle_get(mib, pdu) -> list:
    out = []
    for vb in pdu.varbindlist or []:
        key = tuple(int(x) for x in vb.oid.val.split("."))
        val = mib.get(key, ASN1_STRING(b""))
        out.append(SNMPvarbind(oid=ASN1_OID(oid_str(key)), value=val))
    return out


def handle_bulk(mib, pdu) -> list:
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
    if community != args.rw_community:
        return ERR_NOT_WRITABLE
    for vb in pdu.varbindlist or []:
        oid = vb.oid.val
        val = getattr(vb.value, "val", vb.value)
        if oid == f"{IF_ADMIN_STATUS}.{args.admin_ifindex}":
            want = int(val)
            action = "up" if want == 1 else "down"
            sh(f"ip link set {args.admin_if} {action}")
            log(f"SET ifAdminStatus.{args.admin_ifindex}={want} -> ip link set {args.admin_if} {action}")
    return ERR_NO_ERROR


def process(args, data: bytes):
    try:
        msg = SNMP(data)
    except Exception:  # noqa: BLE001
        return None
    community = msg.community.val
    if isinstance(community, bytes):
        community = community.decode("utf-8", "replace")
    if community not in (args.ro_community, args.rw_community):
        return None

    pdu = msg.PDU
    req_id = getattr(pdu.id, "val", 0)
    error = ERR_NO_ERROR
    if isinstance(pdu, (SNMPget, SNMPnext)):
        vbs = handle_get(build_mib(args), pdu)
    elif isinstance(pdu, SNMPbulk):
        vbs = handle_bulk(build_mib(args), pdu)
    elif isinstance(pdu, SNMPset):
        error = handle_set(args, community, pdu)
        vbs = [SNMPvarbind(oid=ASN1_OID(vb.oid.val), value=vb.value) for vb in (pdu.varbindlist or [])]
    else:
        return None

    resp = SNMP(
        version=msg.version.val,
        community=community,
        PDU=SNMPresponse(id=req_id, error=error, error_index=0, varbindlist=vbs),
    )
    return bytes(resp)


def main() -> int:
    global VERBOSE
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="::")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--ro-community", default="public")
    ap.add_argument("--rw-community", default="private")
    ap.add_argument("--admin-ifindex", type=int, default=2)
    ap.add_argument("--admin-if", default="nat64")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    VERBOSE = args.verbose

    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.listen, args.port))
    log(f"listening on [{args.listen}]:{args.port} ifAdminStatus.{args.admin_ifindex} -> {args.admin_if}")

    while True:
        try:
            data, addr = sock.recvfrom(65535)
        except KeyboardInterrupt:
            break
        except Exception:  # noqa: BLE001
            continue
        reply = process(args, data)
        if reply is not None:
            try:
                sock.sendto(reply, addr)
            except Exception:  # noqa: BLE001
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
