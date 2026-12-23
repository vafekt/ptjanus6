"""ptjanus6 - IPv6 and IPv6-transition-technology offensive security toolkit.

Janus: the Roman god of transitions, gateways and duality - the theme of IPv6
transition technologies and dual-stack networks.

A modular, pentest/red-team toolkit for native IPv6 and every IPv6 transition
technology (NAT64/DNS64, DS-Lite, 464XLAT, MAP-E/MAP-T, lw4o6, 6rd, Teredo). Each
attack is one plugin; the engine attacks by default and a kill-switch reverts any
injected state on exit. Pass ``--dry-run`` for a no-send preview.
"""
from ptjanus6._version import __version__

__all__ = ["__version__"]
