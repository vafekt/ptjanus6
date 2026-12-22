"""Write built attack packets to a pcap, so a dry-run produces an artifact you can
inspect in Wireshark (or replay) before/while firing the real attack."""
from __future__ import annotations

import os

from scapy.utils import wrpcap


def write_pcap(path: str, packets: list) -> str:
    """Write packets to ``path`` (creating parent dirs as needed) and return the path."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    wrpcap(path, packets)
    return path
