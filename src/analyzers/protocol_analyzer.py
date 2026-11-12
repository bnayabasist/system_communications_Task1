"""V3 custom-protocol analyzer slot.

Decoding an application protocol is not implemented. The class exists so
task 3 stays behind `AnalyzerBase` instead of a separate script.
"""

from __future__ import annotations

from collections.abc import Sequence

from src.core.analyzer_base import AnalyzerBase
from src.core.models import AnalysisResult, PacketRecord, VisualizationSpec


class ProtocolAnalyzer(AnalyzerBase):
    @property
    def name(self) -> str:
        return "protocol"

    def analyze(self, packets: Sequence[PacketRecord]) -> AnalysisResult:
        return AnalysisResult(
            analyzer_name=self.name,
            summary="Custom protocol analysis is a V3 stub and is not implemented.",
            evidence=(),
            confidence=0.0,
        )

    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        return []
