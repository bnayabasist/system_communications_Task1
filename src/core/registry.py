"""Register analyzers without editing the Streamlit app.

Discovery imports every concrete `AnalyzerBase` in a package. A future
DNS or flow analyzer is a new module, not a new `if` in `app.py`.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from collections.abc import Iterator, Sequence

from src.core.analyzer_base import AnalyzerBase
from src.core.models import AnalysisResult, PacketRecord


class AnalyzerRegistry:
    """Ordered collection of analyzer instances, keyed by `name`."""

    def __init__(self) -> None:
        self._analyzers: dict[str, AnalyzerBase] = {}

    def register(self, analyzer: AnalyzerBase) -> None:
        """Add an analyzer. Raises if its name is blank or already used.

        Why reject duplicates: two plugins named "http" would make a later
        result look like it came from the first one.
        """
        key = analyzer.name.strip()
        if not key:
            raise ValueError("Analyzer name must not be empty.")
        if key in self._analyzers:
            existing = type(self._analyzers[key]).__name__
            raise ValueError(
                f"Analyzer name '{key}' is already used by {existing}."
            )
        self._analyzers[key] = analyzer

    def get(self, name: str) -> AnalyzerBase:
        try:
            return self._analyzers[name]
        except KeyError as exc:
            known = ", ".join(sorted(self._analyzers)) or "(none)"
            raise KeyError(f"Unknown analyzer '{name}'. Registered: {known}.") from exc

    def analyzers(self) -> tuple[AnalyzerBase, ...]:
        """Analyzers in name order so the UI does not depend on import order."""
        return tuple(self._analyzers[name] for name in sorted(self._analyzers))

    def analyze_all(self, packets: Sequence[PacketRecord]) -> tuple[AnalysisResult, ...]:
        """Run every registered analyzer. The app does not call this yet.

        The method exists so a later screen can show results without a
        hardcoded list of analyzer classes.
        """
        return tuple(analyzer.analyze(packets) for analyzer in self.analyzers())

    def __iter__(self) -> Iterator[AnalyzerBase]:
        return iter(self.analyzers())

    def __len__(self) -> int:
        return len(self._analyzers)


def discover_analyzers(package_name: str = "src.analyzers") -> AnalyzerRegistry:
    """Register every concrete analyzer class defined in `package_name`.

    Why importlib instead of a list in the UI: `app.py` should not change
    when a new analyzer file is added. Classes must be defined in that
    package (imported names are ignored) and must be constructable with
    no arguments.
    """
    package = importlib.import_module(package_name)
    package_path = getattr(package, "__path__", None)
    if package_path is None:
        raise TypeError(f"{package_name} is not a package.")

    registry = AnalyzerRegistry()
    for module_info in pkgutil.iter_modules(package_path):
        if module_info.name.startswith("_"):
            continue
        module_name = f"{package_name}.{module_info.name}"
        module = importlib.import_module(module_name)
        for candidate in vars(module).values():
            if not _is_analyzer_class(candidate, module_name):
                continue
            registry.register(candidate())
    return registry


def _is_analyzer_class(candidate: object, module_name: str) -> bool:
    if not isinstance(candidate, type):
        return False
    # Skip classes that a module imported from somewhere else. Otherwise
    # re-exporting HTTPAnalyzer would register it twice.
    if candidate.__module__ != module_name:
        return False
    if not issubclass(candidate, AnalyzerBase):
        return False
    return not inspect.isabstract(candidate)
