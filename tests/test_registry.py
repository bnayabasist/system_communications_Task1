"""Open-closed registry: new analyzers register without editing the UI."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from src.core.analyzer_base import AnalyzerBase
from src.core.models import AnalysisResult, PacketRecord, VisualizationSpec
from src.core.registry import AnalyzerRegistry, discover_analyzers


class _NamedAnalyzer(AnalyzerBase):
    def __init__(self, analyzer_name: str) -> None:
        self._analyzer_name = analyzer_name

    @property
    def name(self) -> str:
        return self._analyzer_name

    def analyze(self, packets: list[PacketRecord] | tuple[PacketRecord, ...]) -> AnalysisResult:
        return AnalysisResult(
            analyzer_name=self.name,
            summary=str(len(packets)),
            confidence=1.0,
        )

    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        return [VisualizationSpec(title="packets", kind="count", data=(("count", len(result.summary)),))]


def test_builtin_analyzers_are_discovered() -> None:
    registry = discover_analyzers()
    assert [analyzer.name for analyzer in registry.analyzers()] == [
        "flow",
        "http",
        "protocol",
    ]


def test_discovered_stubs_do_not_emit_charts() -> None:
    packets = [PacketRecord(frame_number=1, timestamp=1.0, length=10, protocol="HTTP")]
    for result in discover_analyzers().analyze_all(packets):
        analyzer = discover_analyzers().get(result.analyzer_name)
        assert result.evidence == ()
        assert result.confidence == 0.0
        assert analyzer.get_visualizations(result) == []


def test_duplicate_name_is_rejected() -> None:
    registry = AnalyzerRegistry()
    registry.register(_NamedAnalyzer("http"))
    with pytest.raises(ValueError, match="http"):
        registry.register(_NamedAnalyzer("http"))


def test_blank_name_is_rejected() -> None:
    registry = AnalyzerRegistry()
    with pytest.raises(ValueError, match="empty"):
        registry.register(_NamedAnalyzer("   "))


def test_unknown_analyzer_names_the_ones_that_exist() -> None:
    registry = AnalyzerRegistry()
    registry.register(_NamedAnalyzer("flow"))
    with pytest.raises(KeyError, match="flow"):
        registry.get("missing")


def test_manual_register_runs_without_a_ui_edit() -> None:
    registry = AnalyzerRegistry()
    registry.register(_NamedAnalyzer("echo"))
    packets = (
        PacketRecord(frame_number=1, timestamp=1.0, length=1),
        PacketRecord(frame_number=2, timestamp=2.0, length=1),
    )
    results = registry.analyze_all(packets)
    assert results[0].summary == "2"
    assert registry.get("echo").get_visualizations(results[0])[0].kind == "count"


def test_new_package_module_is_discovered(tmp_path: Path, monkeypatch) -> None:
    package = tmp_path / "plugin_analyzers"
    package.mkdir()
    (package / "__init__.py").write_text('"""Temporary analyzers for discovery."""\n', encoding="utf-8")
    (package / "extra_analyzer.py").write_text(
        "\n".join(
            [
                "from src.core.analyzer_base import AnalyzerBase",
                "from src.core.models import AnalysisResult",
                "",
                "class ExtraAnalyzer(AnalyzerBase):",
                "    @property",
                "    def name(self) -> str:",
                '        return "extra"',
                "",
                "    def analyze(self, packets):",
                "        return AnalysisResult(analyzer_name=self.name, summary='extra')",
                "",
                "    def get_visualizations(self, result):",
                "        return []",
                "",
            ]
        ),
        encoding="utf-8",
    )
    # Re-exporting ExtraAnalyzer must not register it a second time.
    (package / "reexport.py").write_text(
        "from plugin_analyzers.extra_analyzer import ExtraAnalyzer\n",
        encoding="utf-8",
    )
    (package / "incomplete.py").write_text(
        "\n".join(
            [
                "from src.core.analyzer_base import AnalyzerBase",
                "",
                "class Incomplete(AnalyzerBase):",
                "    @property",
                "    def name(self) -> str:",
                '        return "incomplete"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))

    registry = discover_analyzers("plugin_analyzers")

    assert [analyzer.name for analyzer in registry.analyzers()] == ["extra"]


def test_app_does_not_name_analyzer_classes() -> None:
    source = Path("src/ui/app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    assert names.isdisjoint({"HTTPAnalyzer", "FlowAnalyzer", "ProtocolAnalyzer"})

