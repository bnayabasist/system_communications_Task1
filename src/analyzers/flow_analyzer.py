"""V2 flow analyzer slot.

Five-tuple flows and direction are not computed. The class is registered
now so task 2 can implement `analyze` without a new UI entry point.
"""

from __future__ import annotations

from collections.abc import Sequence

from src.core.analyzer_base import AnalyzerBase
from src.core.models import AnalysisResult, PacketRecord, VisualizationSpec


class FlowAnalyzer(AnalyzerBase):
    @property
    def name(self) -> str:
        return "flow"

    def analyze(self, packets: Sequence[PacketRecord]) -> AnalysisResult:
        return AnalysisResult(
            analyzer_name=self.name,
            summary="Flow analysis is a V2 stub and is not implemented.",
            evidence=(),
            confidence=0.0,
        )

    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        return []
