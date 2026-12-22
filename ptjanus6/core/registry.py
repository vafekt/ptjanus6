"""Plugin discovery and the coverage matrix.

The registry walks :mod:`ptjanus6.plugins`, finds every concrete
:class:`~ptjanus6.core.plugin.AttackPlugin` *defined in* a scanned module, and exposes
them by id / alias / category. Discovery is defensive: one plugin module that fails to
import, or a shared base class imported into another module, must never take down the
whole CLI. It also produces the coverage matrix - the ``list`` command's output.
"""
from __future__ import annotations

import importlib
import inspect
import pkgutil
import sys
from dataclasses import dataclass

from ptjanus6.core.plugin import AttackPlugin


@dataclass
class CoverageRow:
    category: str
    id: str
    name: str
    survey_ref: str
    rfc_refs: tuple[str, ...]
    severity: str


class Registry:
    """Holds the discovered plugins and answers lookups."""

    def __init__(self) -> None:
        self._by_id: dict[str, type[AttackPlugin]] = {}
        self._aliases: dict[str, str] = {}
        self.import_errors: list[tuple[str, str]] = []   # (module, message)
        self.warnings: list[str] = []

    # ------------------------------------------------------------------ discovery
    def discover(self, package: str = "ptjanus6.plugins") -> "Registry":
        pkg = importlib.import_module(package)

        def _onerror(name: str) -> None:
            exc = sys.exc_info()[1]
            self.import_errors.append((name, str(exc)))

        for mod in pkgutil.walk_packages(pkg.__path__, prefix=package + ".", onerror=_onerror):
            if mod.ispkg:
                continue
            try:
                module = importlib.import_module(mod.name)
            except Exception as exc:  # one bad module must not abort discovery (C2)
                self.import_errors.append((mod.name, str(exc)))
                continue
            for _, obj in inspect.getmembers(module, inspect.isclass):
                # Only classes *defined in* this module - not bases imported into it (C1).
                if obj.__module__ != module.__name__:
                    continue
                if (
                    issubclass(obj, AttackPlugin)
                    and obj is not AttackPlugin
                    and not inspect.isabstract(obj)
                    and getattr(obj, "id", "")
                ):
                    self._register(obj)
        return self

    def _register(self, plugin_cls: type[AttackPlugin]) -> None:
        if plugin_cls.id in self._by_id:
            existing = self._by_id[plugin_cls.id].__module__
            self.warnings.append(
                f"duplicate plugin id '{plugin_cls.id}' "
                f"({existing} vs {plugin_cls.__module__}) - keeping the first"
            )
            return
        try:
            plugin_cls.validate()
        except Exception as exc:
            # validate() instantiates the plugin and calls options(); a broken __init__ or
            # options() raising ANY exception (not just TypeError) must be recorded as a
            # skipped module, never crash discovery of every other plugin and the CLI.
            self.import_errors.append((plugin_cls.__module__, str(exc)))
            return
        self._by_id[plugin_cls.id] = plugin_cls
        for alias in plugin_cls.aliases:
            if alias in self._by_id or alias in self._aliases:
                self.warnings.append(
                    f"alias '{alias}' of '{plugin_cls.id}' collides - ignoring that alias"
                )
                continue
            self._aliases[alias] = plugin_cls.id

    # ------------------------------------------------------------------ lookups
    def get(self, key: str) -> type[AttackPlugin] | None:
        if key in self._by_id:
            return self._by_id[key]
        if key in self._aliases:
            return self._by_id[self._aliases[key]]
        return None

    def all(self) -> list[type[AttackPlugin]]:
        return sorted(self._by_id.values(), key=lambda p: (p.category, p.id))

    def categories(self) -> dict[str, list[type[AttackPlugin]]]:
        out: dict[str, list[type[AttackPlugin]]] = {}
        for plugin in self.all():
            out.setdefault(plugin.category, []).append(plugin)
        return out

    def in_category(self, category: str) -> list[type[AttackPlugin]]:
        return [p for p in self.all() if p.category == category]

    # ------------------------------------------------------------------ coverage
    def coverage(self) -> list[CoverageRow]:
        rows: list[CoverageRow] = []
        for plugin_cls in self.all():
            plugin = plugin_cls()
            rows.append(
                CoverageRow(
                    category=plugin.category,
                    id=plugin.id,
                    name=plugin.name,
                    survey_ref=plugin.survey_ref,
                    rfc_refs=plugin.rfc_refs,
                    severity=plugin.severity,
                )
            )
        return rows


def load_registry() -> Registry:
    """Build and populate a registry (the normal entrypoint)."""
    return Registry().discover()
