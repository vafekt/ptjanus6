"""Campaign data model: what the orchestrator detected, selected and produced.

The campaign layer drives the existing engine end to end - recon, mechanism
detection, module selection, and (when authorized) execution and verification - and
gathers the whole run into one :class:`CampaignResult`. Keeping that result as plain
data (no engine handles, no open sniffers, no packets held live) lets the reporter
and any test read a finished campaign without touching the wire.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ptjanus6.core.plugin import AttackResult, RunMode

# Recon finding types that name a discovered asset rather than a rated issue.
_ASSET_TYPES = frozenset({"router", "host", "dhcp6-server", "dhcp6-client"})

# Severity ranking shared by the rollup (most severe first).
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Detection:
    """One mechanism inferred from recon, with the evidence that named it.

    ``confidence`` is deliberately honest about how the mechanism was seen:

    * ``confirmed`` - direct protocol evidence (an AFTR-Name option, a PREF64 PIO);
    * ``likely`` - strong but indirect (DNS64 synthesis implying a NAT64);
    * ``possible`` - associative (PCP typically fronting an observed NAT64);
    * ``applicable`` - ambient IPv6 link surface, not a detected transition mechanism.

    ``reasons`` keeps the human-readable evidence so a report never shows a bare guess.
    """

    mechanism: str
    name: str
    confidence: str
    reasons: list[str] = field(default_factory=list)


@dataclass
class ModuleOutcome:
    """The result of selecting (and, in a sending run, executing) one attack module."""

    module_id: str
    mechanism: str
    ran: bool = False
    result: "AttackResult | None" = None
    error: str | None = None


@dataclass
class CampaignResult:
    """The whole campaign: recon assets, detections, selection and per-module results."""

    interface: str
    mode: "RunMode"
    targets: list[str] = field(default_factory=list)
    recon_findings: list[dict] = field(default_factory=list)
    detections: list[Detection] = field(default_factory=list)
    selected_modules: list[str] = field(default_factory=list)
    outcomes: list[ModuleOutcome] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def assets(self) -> list[dict]:
        """Recon findings that name a discovered asset (router / host / DHCPv6)."""
        return [f for f in self.recon_findings if f.get("type") in _ASSET_TYPES]

    @property
    def all_findings(self) -> list[dict]:
        """Every finding the campaign produced: recon plus each module's own."""
        out = list(self.recon_findings)
        for outcome in self.outcomes:
            if outcome.result is not None:
                out.extend(getattr(outcome.result, "findings", []) or [])
        return out

    def rollup(self) -> dict[str, int]:
        """Findings by explicit severity across the whole campaign (most severe first)."""
        return severity_rollup(self.all_findings)

    def to_dict(self) -> dict:
        """A plain, JSON-serializable view of the campaign (for ``-j`` output / pipelines)."""
        return {
            "interface": self.interface,
            "mode": self.mode.value,
            "targets": list(self.targets),
            "assets": self.assets,
            "detections": [
                {"mechanism": d.mechanism, "name": d.name,
                 "confidence": d.confidence, "reasons": list(d.reasons)}
                for d in self.detections
            ],
            "selected_modules": list(self.selected_modules),
            "outcomes": [
                {"module_id": o.module_id, "mechanism": o.mechanism, "ran": o.ran,
                 "packets_built": o.result.packets_built if o.result else 0,
                 "packets_sent": o.result.packets_sent if o.result else 0,
                 "findings": len(o.result.findings or []) if o.result else 0,
                 "error": o.error}
                for o in self.outcomes
            ],
            "rollup": self.rollup(),
            "notes": list(self.notes),
        }


def severity_rollup(findings: list[dict]) -> dict[str, int]:
    """Count findings by their ``severity`` key, ordered most severe first.

    Findings with no ``severity`` (bare asset rows) are not counted - the rollup rates
    issues, not the asset inventory.
    """
    counts = Counter(
        str(f["severity"]).lower() for f in findings if f.get("severity")
    )
    return dict(sorted(counts.items(), key=lambda kv: _SEV_ORDER.get(kv[0], 5)))
