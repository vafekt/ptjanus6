"""Kill-switch model: KillSwitch semantics and undo arming inside run() (I2)."""
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, RunMode
from ptjanus6.core.safety import KillSwitch


# --------------------------------------------------------------------------- KillSwitch
def test_killswitch_fires_lifo_once():
    ks = KillSwitch()
    order = []
    ks.register(lambda: order.append(1))
    ks.register(lambda: order.append(2))
    ks.register(lambda: order.append(3))
    assert ks._armed is True

    ks.fire()
    assert order == [3, 2, 1], "undos must run last-in-first-out"

    ks.fire()  # fire-once: a second fire must be a no-op
    assert order == [3, 2, 1]


def test_killswitch_best_effort_continues_after_a_failing_undo():
    ks = KillSwitch()
    seen = []

    def boom():
        raise RuntimeError("undo blew up")

    ks.register(lambda: seen.append("a"))
    ks.register(boom)
    ks.register(lambda: seen.append("c"))
    ks.fire()
    # LIFO: c, then the raising undo (swallowed), then a - all non-failing undos run.
    assert seen == ["c", "a"]


def test_killswitch_unarmed_until_first_register():
    ks = KillSwitch()
    assert ks._armed is False
    assert ks._fired is False


# --------------------------------------------------------------------------- I2
class _UndoViaCustomExecute(AttackPlugin):
    """Undoable plugin that OVERRIDES _execute (and never actually sends). Proves undo
    arming lives in run(), so a plugin with a custom send loop still gets its undo armed."""
    id = "t-undo-exec"
    name = "undo-exec"
    category = "t"
    dangerous = False      # keep authorization trivially satisfied
    undoable = True

    def __init__(self):
        self.reverted = []

    def build(self, ctx):
        return []

    def undo(self, ctx):
        return lambda: self.reverted.append("reverted")

    def _execute(self, ctx, packets, result):
        result.notes.append("custom _execute ran")
        return 0  # sends nothing


def test_undo_is_armed_in_run_even_with_custom_execute(spy_send):
    plugin = _UndoViaCustomExecute()
    ks = KillSwitch()
    ctx = AttackContext(interface="eth0", mode=RunMode.ATTACK, killswitch=ks,
                        src_mac="02:00:00:00:00:01", src_ip="fe80::1")
    result = plugin.run(ctx)

    assert len(ks._undos) == 1, "run() must register the undo before dispatching to _execute"
    assert "custom _execute ran" in result.notes
    assert spy_send.total == 0

    ks.fire()
    assert plugin.reverted == ["reverted"], "the armed undo must be the plugin's undo"


def test_undo_not_armed_when_undo_disabled(spy_send):
    plugin = _UndoViaCustomExecute()
    ks = KillSwitch()
    ctx = AttackContext(interface="eth0", mode=RunMode.ATTACK, killswitch=ks,
                        enable_undo=False, src_mac="02:00:00:00:00:01")
    plugin.run(ctx)
    assert ks._undos == []
