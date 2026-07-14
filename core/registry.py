"""Discover service + network modules and map them to ports/protocols."""
from __future__ import annotations

import importlib
import pkgutil
from typing import Dict, List, Type

import modules
from modules.base import BaseModule, NetworkModule

# Abstract bases that must never be instantiated as modules.
_ABSTRACT = {"base", "network"}


def discover_modules() -> List[Type[BaseModule]]:
    """Import every submodule of `modules` and collect concrete BaseModule subclasses."""
    found: List[Type[BaseModule]] = []
    for _finder, name, _ispkg in pkgutil.iter_modules(modules.__path__):
        if name == "base":
            continue
        mod = importlib.import_module(f"modules.{name}")
        for attr in vars(mod).values():
            if (isinstance(attr, type) and issubclass(attr, BaseModule)
                    and attr not in (BaseModule, NetworkModule)
                    and getattr(attr, "name", "base") not in _ABSTRACT):
                found.append(attr)
    return list(dict.fromkeys(found))


class Registry:
    def __init__(self, ctx, enabled: List[str] = None):
        self.ctx = ctx
        self._by_port: Dict[str, List[BaseModule]] = {}
        self.instances: Dict[str, BaseModule] = {}       # service-scope
        self.network_modules: Dict[str, BaseModule] = {}  # network-scope
        self.all_modules: List[str] = []
        self._build(enabled)

    def _build(self, enabled):
        for cls in discover_modules():
            if enabled and cls.name not in enabled:
                continue
            inst = cls(self.ctx)
            self.all_modules.append(cls.name)
            if getattr(cls, "scope", "service") == "network":
                self.network_modules[cls.name] = inst
                continue
            self.instances[cls.name] = inst
            for port in cls.ports:
                key = f"{port}/{cls.proto}"
                self._by_port.setdefault(key, []).append(inst)

    def modules_for(self, service) -> List[BaseModule]:
        """Return service-scope modules that handle a given Service."""
        mods = list(self._by_port.get(f"{service.port}/{service.proto}", []))
        if not mods and service.name:
            for inst in self.instances.values():
                if inst.proto == service.proto and any(
                        h in service.name.lower() for h in inst.service_hints):
                    mods.append(inst)
        return mods
