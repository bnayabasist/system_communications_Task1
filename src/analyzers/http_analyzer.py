"""HTTP analyzer slot.

Matching a request to its response is a later step. This class only keeps
the registry contract so that work can land here without changing the UI.
"""

from __future__ import annotations

from collections.abc import Sequence

from src.core.analyzer_base import AnalyzerBase
from src.core.models import AnalysisResult, PacketRecord, VisualizationSpec


class HTTPAnalyzer(AnalyzerBase):
    """Reserved V1 analyzer for HTTP transactions.

    `HTTPTransaction` already lists the fields a future matcher must fill
    (method, host, URI, endpoints, status, response time, frame numbers,
    confidence). This stub does not read those fields off packets.
    """

    @property
    def name(self) -> str:
        return "http"

    def analyze(self, packets: Sequence[PacketRecord]) -> AnalysisResult:
        return AnalysisResult(
            analyzer_name=self.name,
            summary="HTTP matching is not part of this scaffold.",
            evidence=(),
            confidence=0.0,
        )

    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        # No Plotly figures here. The overview screen draws the packet count.
        return []
