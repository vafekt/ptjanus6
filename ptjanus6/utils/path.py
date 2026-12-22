"""Paths and per-interface AppDirs storage used by ptjanus6 (mirrors ``ptnetinspector``).

Output lives in the per-user AppDirs data directory by default (or the explicit ``-o``
directory when passed) so running the tool never scatters artifacts into the working tree.
"""
from __future__ import annotations

from pathlib import Path

from ptlibs.app_dirs import AppDirs


def get_output_dir(base_path: str | None = None) -> Path:
    """Return the base output directory, creating it if needed."""
    if base_path is None:
        output_dir = Path(AppDirs("ptjanus6").get_data_dir())
    else:
        output_dir = Path(base_path)
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def get_run_dir(interface: str | None = None, outdir: str | None = None) -> Path:
    """Return the interface-scoped artifact directory (or explicit ``-o`` directory)."""
    if outdir:
        run_dir = Path(outdir)
    else:
        tmp_base = get_output_dir() / "tmp"
        run_dir = (tmp_base / interface) if interface else tmp_base
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir
