"""Output layers: Penterep JSON node, pcap writing, and that the pcap is written from
the ONE authoritative build (I1) - build() is not re-run to produce the artifact."""
import json
import os

from ptlibs.ptjsonlib import PtJsonLib
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
from scapy.utils import rdpcap

from ptjanus6.core import wire
from ptjanus6.core.plugin import AttackPlugin, AttackResult, RunMode
from ptjanus6.main import build_parser, run_attack
from ptjanus6.output import json as json_out
from ptjanus6.output import pcap as pcap_out
from ptjanus6.output import text as text_out
from ptjanus6.plugins.nd.ra_rogue import RogueRA


# =========================================================================== JSON
def test_build_json_emits_attack_module_node():
    plugin = RogueRA()
    result = AttackResult(plugin_id=plugin.id, mode=RunMode.DRYRUN,
                          packets_built=1, packets_sent=0, notes=["note"])
    out = json_out.build_json(PtJsonLib(), plugin, result)
    data = json.loads(out)

    blob = json.dumps(data)
    assert "attackModule" in blob
    assert plugin.id in blob
    assert "2.2.1" in blob            # survey ref propagated
    assert '"packetsBuilt"' in blob or "packetsBuilt" in blob


# =========================================================================== pcap
def test_write_pcap_roundtrips(tmp_path):
    frame = (wire.ether_for(wire.ALL_NODES, "02:00:00:00:00:01")
             / IPv6(src="fe80::1", dst=wire.ALL_NODES) / ICMPv6EchoRequest())
    path = str(tmp_path / "sub" / "dir" / "out.pcap")   # parent dirs do not exist yet
    returned = pcap_out.write_pcap(path, [frame])

    assert returned == path
    assert os.path.exists(path), "write_pcap must create parent directories"
    assert len(rdpcap(path)) == 1


# =========================================================================== text
def test_print_report_json_mode_is_silent(capsys):
    text_out.print_report(RogueRA(),
                          AttackResult(plugin_id="x", mode=RunMode.DRYRUN), json_mode=True)
    assert capsys.readouterr().out == ""


def test_print_report_human_mode_prints(capsys):
    text_out.print_report(RogueRA(),
                          AttackResult(plugin_id="x", mode=RunMode.DRYRUN, packets_built=1),
                          json_mode=False)
    out = capsys.readouterr().out
    assert "dry-run" in out
    assert RogueRA().name in out


def test_print_coverage_runs(capsys):
    from ptjanus6.core.registry import load_registry
    text_out.print_coverage(load_registry().coverage())
    out = capsys.readouterr().out
    assert "nd-ra-rogue" in out
    borders = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("+---")]
    assert len(borders) >= 2
    assert len({len(b) for b in borders}) == 1
    assert len({b for b in borders if "=" not in b}) == 1


# =========================================================================== I1
class _CountedBuild(AttackPlugin):
    id = "t-counted"
    name = "counted"
    category = "t"
    dangerous = False
    builds = 0

    def build(self, ctx):
        type(self).builds += 1
        eth = wire.ether_for(wire.ALL_NODES, ctx.src_mac or wire.PLACEHOLDER_MAC)
        return [eth / IPv6(src="fe80::1", dst=wire.ALL_NODES) / ICMPv6EchoRequest()]


class _FakeRegistry:
    def __init__(self, cats):
        self._cats = cats

    def categories(self):
        return self._cats


def test_pcap_written_from_single_build(spy_send, tmp_path):
    """I1: run_attack builds once and writes the pcap from result.packets - it does not
    call build() a second time to regenerate the artifact."""
    _CountedBuild.builds = 0
    path = str(tmp_path / "counted.pcap")
    parser = build_parser(_FakeRegistry({"t": [_CountedBuild]}))
    args = parser.parse_args(["t", "t-counted", "--dry-run", "--pcap", path])

    rc = run_attack(args, args._plugin_cls, PtJsonLib())

    assert rc == 0
    assert _CountedBuild.builds == 1, "build() must run exactly once for a dry-run + pcap"
    assert os.path.exists(path)
    assert len(rdpcap(path)) == 1
    assert spy_send.total == 0


def test_build_json_includes_ctx_properties_and_child_finding_nodes():
    from ptjanus6.core.context import AttackContext

    plugin = RogueRA()
    ctx = AttackContext(
        interface="eth0",
        src_mac="02:11:22:33:44:55",
        src_ip="fe80::1",
        targets=["2001:db8::/64"],
        ipv6=True,
    )
    result = AttackResult(
        plugin_id=plugin.id,
        mode=RunMode.DRYRUN,
        packets_built=1,
        packets_sent=0,
        findings=[{"type": "router", "address": "fe80::1", "mac": "aa:bb:cc:dd:ee:ff"}],
    )
    data = json.loads(json_out.build_json(PtJsonLib(), plugin, result, ctx=ctx))
    assert data["results"]["properties"]["interface"] == "eth0"
    assert data["results"]["properties"]["ipMode"] == "IPv6"
    nodes = data["results"]["nodes"]
    assert nodes[0]["type"] == "attackModule"
    assert nodes[0]["parentType"] == "Site"
    assert nodes[0]["parent"] is None
    assert nodes[1]["type"] == "Router"
    assert nodes[1]["parentType"] == "attackModule"
    assert nodes[1]["parent"] == nodes[0]["key"]


def test_appdirs_run_dir_helper(tmp_path):
    from ptjanus6.utils.path import get_output_dir, get_run_dir

    custom = get_output_dir(str(tmp_path / "appdir"))
    assert custom.exists()
    explicit = get_run_dir("eth0", str(tmp_path / "explicit"))
    assert explicit == tmp_path / "explicit" and explicit.exists()
