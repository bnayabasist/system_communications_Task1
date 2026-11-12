"""Analyzer contract shared by V1, V2, and V3.

A new analysis is a new subclass. The Streamlit app stays closed: it does
not import analyzer modules and it does not grow a branch per protocol.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from src.core.models import AnalysisResult, PacketRecord, VisualizationSpec


class AnalyzerBase(ABC):
    """One stateless pass over `PacketRecord`s.

    Instances take no required constructor arguments so the registry can
    construct them. They must not open capture files and must not import
    pyshark — the loader already turned the file into records.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Registry key. Unique among analyzers registered together."""

    @abstractmethod
    def analyze(self, packets: Sequence[PacketRecord]) -> AnalysisResult:
        """Return findings for these packets.

        The sequence may be empty. Callers that loaded a capture will not
        pass an empty capture, because the loader rejects that case first.
        """

    @abstractmethod
    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        """Describe charts for a result this analyzer produced.

        The result is passed in so the analyzer does not have to remember
        the last run. Returning specs (not figures) keeps Plotly out of
        this layer. This scaffold expects no charts beyond a packet count
        rendered by the UI itself.
        """
