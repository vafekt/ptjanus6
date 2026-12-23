"""The run context handed to every plugin: who we are, what we target, how we run."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from ptjanus6.core.plugin import RunMode
from ptjanus6.core.safety import KillSwitch


@dataclass
class AttackContext:
    """Everything a plugin needs to build and (optionally) run an attack.

    The context is deliberately plain data: plugins read it, they do not mutate the
    engine through it. Plugin-specific knobs live in ``opts`` (populated from the
    plugin's :meth:`~ptjanus6.core.plugin.AttackPlugin.options`).
    """

    interface: str
    mode: RunMode = RunMode.ATTACK

    # source identity (resolved once by the runner from the interface; always set)
    src_mac: str | None = None
    src_ip: str | None = None

    # engagement scope: recorded in the JSON/report and used to pick a representative
    # destination host; not enforced (it does not block out-of-scope sends)
    targets: list[str] = field(default_factory=list)

    # authorization + run shape
    authorized: bool = False
    count: int = 1            # repeats (proactive) / triggers (reactive); 0 => continuous
    rate: float = 0.0         # packets per second cap; 0 => unlimited
    period: float = 0.0       # seconds between packets (alternative to rate)
    timeout: float = 0.0      # seconds to listen (reactive); 0 => until count/interrupt
    verify_window: float = 0.0  # seconds to observe the attacker-visible effect (0 => off)

    # output / verbosity / IP family selection
    verbose: bool = False
    less: bool = False
    ipv4: bool = False
    ipv6: bool = False
    json_mode: bool = False
    outdir: str | None = None
    pcap_path: str | None = None

    # safety
    enable_undo: bool = True
    killswitch: KillSwitch = field(default_factory=KillSwitch)

    # plugin-specific options
    opts: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Accept a raw "dry-run"/"attack" string for mode; fail fast on anything invalid
        # (so ctx.mode.sends_packets can never AttributeError on a stray string).
        if not isinstance(self.mode, RunMode):
            self.mode = RunMode(self.mode)

    def opt(self, name: str, default: Any = None) -> Any:
        """Read a plugin-specific option by name."""
        return self.opts.get(name, default)

    def target_host(self, default: str | None = None) -> str | None:
        """A concrete destination address from the first ``--target`` entry.

        ``--target`` is an authorization *scope* and may legitimately be a prefix, but a
        module that aims at a single host needs a concrete address. A bare address is
        returned unchanged; a CIDR resolves to a representative host inside it (network
        address + 1, or the address itself for a /128-style single-host entry); with no
        declared scope the caller's own ``default`` is used. This keeps ``targets`` meaning
        "scope" (recorded and reported) while still giving single-target modules a usable dst.
        """
        if not self.targets:
            return default
        entry = str(self.targets[0]).strip()
        try:
            ipaddress.ip_address(entry)
            return entry
        except ValueError:
            pass
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return default
        return str(net.network_address + 1) if net.num_addresses > 1 else str(net.network_address)
