#!/usr/bin/env python3
"""Tiny IPv6 multicast tx/rx helper for the MLD-snooping lab.
  tx: send N UDP datagrams to (group, port) out <iface>  (issues NO MLD join itself)
  rx: JOIN the group on <iface> (real MLD report) and count datagrams for <secs>
Prints a single machine-readable line. Fabricates nothing: rx prints the real count."""
import argparse, socket, struct, time, sys

PORT = 5000

def if_index(name):
    return socket.if_nametoindex(name)

def tx(a):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, a.hops)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, if_index(a.iface))
    for i in range(a.num):
        s.sendto(b"mcast-%d" % i, (a.group, PORT))
        time.sleep(a.gap)
    print("TX %d" % a.num)

def rx(a):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", PORT))
    idx = if_index(a.iface)
    mreq = socket.inet_pton(socket.AF_INET6, a.group) + struct.pack("@I", idx)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
    s.settimeout(0.3)
    end = time.time() + a.secs
    n = 0
    while time.time() < end:
        try:
            s.recv(2048); n += 1
        except socket.timeout:
            pass
    print("RX %d" % n)

p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="cmd", required=True)
t = sub.add_parser("tx"); t.add_argument("--iface", default="eth1"); t.add_argument("--group", required=True); t.add_argument("--num", type=int, default=10); t.add_argument("--hops", type=int, default=2); t.add_argument("--gap", type=float, default=0.1); t.set_defaults(fn=tx)
r = sub.add_parser("rx"); r.add_argument("--iface", default="eth1"); r.add_argument("--group", required=True); r.add_argument("--secs", type=float, default=3.0); r.set_defaults(fn=rx)
a = p.parse_args(); a.fn(a)
