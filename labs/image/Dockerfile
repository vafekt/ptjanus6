# One image, every role: router (radvd), victim (dhclient), DHCPv6 server (kea),
# NAT64 translator (tayga + iptables), AFTR/B4 (kernel ipip6), and attacker
# (ptjanus6 + scapy). Keeps the testbed trivial to manage.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping tcpdump procps ndisc6 \
        iptables conntrack tayga \
        radvd kea-dhcp6-server isc-dhcp-client \
        python3 python3-pip \
        python3-scapy python3-netifaces python3-netaddr python3-tabulate \
    && rm -rf /var/lib/apt/lists/*

# ptlibs is not packaged in Debian; the rest come from apt (no compiler needed).
# Debian bookworm ships scapy 2.5.0, which lacks the RFC 8781 PREF64 option
# (ICMPv6NDOptPREF64, added in scapy 2.6.0) that nat64-pref64-rogue needs - without it
# that plugin fails to import and is silently skipped. Pin a scapy that has it; the pip
# copy in /usr/local shadows the older apt one on sys.path.
RUN pip3 install --no-cache-dir --break-system-packages ptlibs 'scapy>=2.6.0'

# ptjanus6 source is bind-mounted at /opt/ptjanus6 by the topology.
ENV PYTHONPATH=/opt/ptjanus6
ENV PT=/opt/ptjanus6

# Keep nodes alive; roles are configured via clab `exec`.
CMD ["sleep", "infinity"]
