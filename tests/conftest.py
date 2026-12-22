"""Shared fixtures for the ptjanus6 test-hardening suite.

Two global safety properties are enforced here for the WHOLE suite:

* No test ever leaves a process-global ``atexit`` / signal handler installed, and no
  ``KillSwitch`` undo fires at interpreter exit (``_neutralize_exit_hooks``). The
  ``KillSwitch`` arming logic is still exercised (``_armed`` flips); only its global
  side effects are stubbed.
* Nothing is ever put on the wire: ``spy_send`` replaces every send primitive with a
  counter so a test can assert ZERO packets were sent.
"""
from __future__ import annotations

import atexit
import importlib
import signal
import sys
import textwrap
import uuid

import pytest


@pytest.fixture(autouse=True)
def _neutralize_exit_hooks(monkeypatch):
    """Stop ``KillSwitch.arm()`` from touching process-global exit/signal state.

    ``arm()`` calls ``atexit.register(self.fire)`` and ``signal.signal(...)``; left
    live, every armed KillSwitch would fire its undo at the end of the pytest session
    (potentially sending a real withdraw packet once monkeypatches are undone) and the
    last-armed instance would own SIGINT/SIGTERM for the rest of the run. Neutralise the
    side effects only - the arming *logic* still runs.
    """
    monkeypatch.setattr(atexit, "register", lambda *a, **k: None)
    monkeypatch.setattr(signal, "signal", lambda *a, **k: None)
    yield


class _SendCounter(dict):
    @property
    def total(self) -> int:
        return sum(self.values())


@pytest.fixture
def spy_send(monkeypatch):
    """Replace every send/resolve primitive with a counter. Assert ``.total == 0``.

    Covers the one send path ptjanus6 uses (``wire.sendp_l2``) plus the underlying
    scapy primitives and the Neighbor-Discovery resolver, so a stray serialize-time NS
    or a direct scapy send would be caught too.
    """
    counter = _SendCounter(sendp_l2=0, sendp=0, send=0, getmacbyip6=0)

    def _bump(key):
        def _f(*a, **k):
            counter[key] += 1
        return _f

    from ptjanus6.core import wire
    import scapy.sendrecv as _sr
    import scapy.layers.inet6 as _inet6

    monkeypatch.setattr(wire, "sendp_l2", _bump("sendp_l2"))
    monkeypatch.setattr(_sr, "sendp", _bump("sendp"), raising=False)
    monkeypatch.setattr(_sr, "send", _bump("send"), raising=False)
    monkeypatch.setattr(_inet6, "getmacbyip6", _bump("getmacbyip6"), raising=False)
    return counter


@pytest.fixture
def make_plugin_pkg(tmp_path):
    """Factory: build a throwaway plugin package on disk and return its import name.

    Keeps registry-resilience experiments out of ``ptjanus6/plugins/``. Each call gets
    a unique package under ``tmp_path`` so scenarios never bleed into each other.
    ``modules`` maps ``"name.py" -> source``; an ``__init__.py`` is added automatically,
    so modules may use relative imports (``from .a import Foo``).
    """
    created: list[str] = []

    def _make(modules: dict[str, str]) -> str:
        pkgname = "tjfix_" + uuid.uuid4().hex[:10]
        root = tmp_path / pkgname
        root.mkdir()
        (root / "__init__.py").write_text('"""throwaway test plugin package"""\n')
        for fname, src in modules.items():
            (root / fname).write_text(textwrap.dedent(src))
        if str(tmp_path) not in sys.path:
            sys.path.insert(0, str(tmp_path))
        importlib.invalidate_caches()
        created.append(pkgname)
        return pkgname

    yield _make

    for pkgname in created:
        for mod in [m for m in sys.modules if m == pkgname or m.startswith(pkgname + ".")]:
            del sys.modules[mod]
    p = str(tmp_path)
    while p in sys.path:
        sys.path.remove(p)
