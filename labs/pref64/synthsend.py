#!/usr/bin/env python3
"""CLAT client app: translate an IPv4 destination to <active-PREF64>::IPv4 and send it.

Reads the active NAT64 prefix the CLAT learned (from clatsim) and sends one packet to the
synthesised IPv6 address, letting the kernel route it per the CLAT-installed route. Where the
synthesised address goes (legit NAT64 vs attacker) is the whole point of the pref64-rogue test.
"""
import sys, ipaddress, subprocess

IPV4 = sys.argv[1] if len(sys.argv) > 1 else "192.0.2.1"
raw = open("/tmp/active_pref64").read().strip().split()[0]   # "<prefix>/<len>"
pfx = raw.split("/")[0]
synth = ipaddress.IPv6Address(int(ipaddress.IPv6Address(pfx)) | int(ipaddress.IPv4Address(IPV4)))
print(f"synth dst={synth} (from {raw})", flush=True)
# use the OS stack so the CLAT-installed kernel route decides the next hop (legit vs attacker)
subprocess.run(["ping6", "-c", "2", "-W", "1", str(synth)], check=False)
