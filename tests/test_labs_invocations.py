"""Static guard: every ptjanus6 invocation in the labs uses a real subcommand and real CLI
flags.

This re-runs each `$PT ...` invocation found in labs/**/*.sh through the REAL argument parser
(dummy values, forced -dry-run) and fails if argparse rejects it with "unrecognized
arguments". It would have caught the bug where every impact-lab call passed the nonexistent
`--attack --i-am-authorized` flags (argparse exit 2, labs sent nothing).

Scope, stated honestly: this checks the invocation STRING parses - not that the flag produces
any effect, and not that the lab works. It is a drift guard against renamed/removed flags and
modules, nothing more.
"""
from __future__ import annotations

import glob
import io
import contextlib
import os
import re
import shlex

import pytest

from ptjanus6.core.registry import load_registry
from ptjanus6.main import build_parser, _normalize_argv, _known_option_names

_LABS = os.path.join(os.path.dirname(__file__), "..", "labs")


def _collect_invocations():
    out = []
    for sh in sorted(glob.glob(os.path.join(_LABS, "**", "*.sh"), recursive=True)):
        text = open(sh).read().replace("\\\n", " ")        # join line continuations
        rel = os.path.relpath(sh, _LABS)
        for line in text.splitlines():
            if "$PT" not in line:
                continue
            after = line.split("$PT", 1)[1]
            # cut at a redirect (incl. fd prefix like 2>&1 / &>), pipe, or control operator
            after = re.split(r"\d*>|&>|\||&&|;|\)", after)[0]
            # substitute shell vars / command subst with a dummy value
            after = re.sub(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|`[^`]*`|\$\([^)]*\)", "1", after)
            after = after.strip()
            if after:
                out.append((rel, after))
    return out


_INVOCATIONS = _collect_invocations()


def test_labs_have_invocations_to_check():
    # guard against a silently-empty scan (e.g. the helper name changing)
    assert len(_INVOCATIONS) >= 40, f"only found {len(_INVOCATIONS)} lab invocations"


@pytest.fixture(scope="module")
def parser_ctx():
    reg = load_registry()
    return build_parser(reg), _known_option_names(reg)


@pytest.mark.parametrize("rel,invocation", _INVOCATIONS, ids=lambda v: v if isinstance(v, str) else None)
def test_lab_invocation_parses(rel, invocation, parser_ctx):
    parser, known = parser_ctx
    try:
        tokens = shlex.split(invocation)
    except ValueError:
        pytest.skip(f"unparseable shell fragment: {invocation!r}")
    if "-dry-run" not in tokens and "--dry-run" not in tokens:
        tokens.append("-dry-run")
    norm = _normalize_argv(tokens, known)
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            parser.parse_args(norm)
    except SystemExit:
        # A value/choice error from dummy substitution is fine, and so is a stray bare
        # positional left by substituting a shell var. The C1 class we guard against is an
        # unknown *flag* (a token starting with '-', e.g. --attack). Fail only on those.
        msg = err.getvalue()
        m = re.search(r"unrecognized arguments:\s*(.*)", msg)
        if m:
            unknown_flags = [t for t in m.group(1).split() if t.startswith("-")]
            assert not unknown_flags, (
                f"{rel}: invocation uses unknown flag(s) {unknown_flags}"
                f"\n  invocation: {invocation}"
            )
