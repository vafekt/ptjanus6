"""The registry discovers plugins and the contract metadata is well-formed."""
from ptjanus6.core.plugin import AttackPlugin
from ptjanus6.core.registry import load_registry


def test_discovers_reference_plugin():
    reg = load_registry()
    assert reg.get("nd-ra-rogue") is not None, "reference plugin must be discovered"


def test_lookup_by_alias():
    reg = load_registry()
    assert reg.get("ra-rogue") is reg.get("nd-ra-rogue")
    assert reg.get("ra") is reg.get("nd-ra-rogue")


def test_plugin_ids_unique_and_prefixed():
    reg = load_registry()
    seen = set()
    for plugin_cls in reg.all():
        assert plugin_cls.id, f"{plugin_cls} missing id"
        assert plugin_cls.id not in seen, f"duplicate id {plugin_cls.id}"
        assert plugin_cls.id.startswith(plugin_cls.category + "-"), (
            f"{plugin_cls.id} should start with its category '{plugin_cls.category}-'"
        )
        seen.add(plugin_cls.id)


def test_contract_metadata_present():
    reg = load_registry()
    for plugin_cls in reg.all():
        p = plugin_cls()
        assert isinstance(p, AttackPlugin)
        assert p.name and p.survey_ref, f"{p.id} missing name/survey_ref"
        assert p.rfc_refs, f"{p.id} must cite at least one RFC"
        assert p.build, f"{p.id} must implement build()"


def test_coverage_matrix_builds():
    reg = load_registry()
    rows = reg.coverage()
    assert rows
    assert all(r.severity for r in rows)
