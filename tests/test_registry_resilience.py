"""Registry discovery is defensive (C1, C2) and degrades gracefully on duplicate ids,
duplicate aliases, and malformed plugins. Each scenario uses a throwaway on-disk plugin
package (see the ``make_plugin_pkg`` fixture) so nothing pollutes ptjanus6/plugins/."""
from ptjanus6.core.registry import Registry

_VALID = """
    from ptjanus6.core.plugin import AttackPlugin
    class {cls}(AttackPlugin):
        id = "{id}"
        name = "{name}"
        category = "fix"
        aliases = {aliases}
        def build(self, ctx):
            return []
"""


def _plugin_src(cls, id_, name="P", aliases="()"):
    return _VALID.format(cls=cls, id=id_, name=name, aliases=aliases)


# --------------------------------------------------------------------------- C1
def test_imported_subclass_not_registered_twice(make_plugin_pkg):
    """C1: a concrete plugin defined in module `a` and merely IMPORTED into module `b`
    is registered once (from `a`), not duplicated from `b`."""
    pkg = make_plugin_pkg({
        "a.py": _plugin_src("Alpha", "fix-alpha", "Alpha"),
        "b.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "from .a import Alpha  # noqa: F401  (imported, must NOT re-register)\n"
            "class Beta(AttackPlugin):\n"
            "    id = 'fix-beta'\n"
            "    name = 'Beta'\n"
            "    category = 'fix'\n"
            "    def build(self, ctx):\n"
            "        return []\n"
        ),
    })
    reg = Registry().discover(pkg)

    assert reg.get("fix-alpha") is not None
    assert reg.get("fix-beta") is not None
    assert reg.get("fix-alpha").__module__.endswith(".a"), "Alpha must come from module a"
    assert not any("fix-alpha" in w for w in reg.warnings), (
        "an imported subclass must not produce a duplicate-id warning"
    )


# --------------------------------------------------------------------------- C2
def test_import_failing_module_does_not_abort_discovery(make_plugin_pkg):
    """C2: one module that raises on import is recorded in import_errors; discovery of
    the other modules still succeeds."""
    pkg = make_plugin_pkg({
        "good.py": _plugin_src("Good", "fix-good", "Good"),
        "broken.py": "raise RuntimeError('boom at import time')\n",
        "alsogood.py": _plugin_src("AlsoGood", "fix-also", "AlsoGood"),
    })
    reg = Registry().discover(pkg)

    assert reg.get("fix-good") is not None
    assert reg.get("fix-also") is not None
    bad = [(m, e) for (m, e) in reg.import_errors if m.endswith(".broken")]
    assert bad and "boom at import time" in bad[0][1]


# --------------------------------------------------------------------------- duplicate id
def test_duplicate_id_keeps_first_and_warns(make_plugin_pkg):
    pkg = make_plugin_pkg({
        "one.py": _plugin_src("One", "fix-dup", "One"),
        "two.py": _plugin_src("Two", "fix-dup", "Two"),
    })
    reg = Registry().discover(pkg)

    assert reg.get("fix-dup").name == "One", "first-discovered (module 'one') is kept"
    assert any("duplicate plugin id 'fix-dup'" in w for w in reg.warnings)


# --------------------------------------------------------------------------- duplicate alias
def test_duplicate_alias_is_ignored_with_warning(make_plugin_pkg):
    pkg = make_plugin_pkg({
        "p1.py": _plugin_src("P1", "fix-p1", "P1", aliases="('shared',)"),
        "p2.py": _plugin_src("P2", "fix-p2", "P2", aliases="('shared',)"),
    })
    reg = Registry().discover(pkg)

    assert reg.get("shared") is reg.get("fix-p1"), "the first claimant keeps the alias"
    assert reg.get("fix-p2") is not None, "the colliding plugin is still registered by id"
    assert any("alias 'shared'" in w for w in reg.warnings)


# --------------------------------------------------------------------------- validate()
def test_malformed_plugin_is_rejected_not_registered(make_plugin_pkg):
    """A proactive plugin that never overrides build() fails validate() and is dropped
    into import_errors rather than registered."""
    pkg = make_plugin_pkg({
        "okp.py": _plugin_src("Okp", "fix-ok", "Okp"),
        "bad.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "class Bad(AttackPlugin):\n"
            "    id = 'fix-bad'\n"
            "    name = 'Bad'\n"
            "    category = 'fix'\n"
            "    # no build() override -> malformed proactive plugin\n"
        ),
    })
    reg = Registry().discover(pkg)

    assert reg.get("fix-ok") is not None
    assert reg.get("fix-bad") is None, "a plugin failing validate() must not be registered"
    assert any(m.endswith(".bad") and "build" in e for (m, e) in reg.import_errors)


# --------------------------------------------------------------------------- real package still OK
def test_real_plugins_package_discovers_cleanly():
    reg = Registry().discover("ptjanus6.plugins")
    assert reg.get("nd-ra-rogue") is not None
    assert reg.import_errors == [], "the shipped plugin package must import without errors"
