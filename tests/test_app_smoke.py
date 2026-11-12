"""Streamlit smoke test: upload/select plus capture stats, no charts."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.core.models import CaptureSummary, EndpointCount, ProtocolCount
from src.core.pcap_loader import PcapLoader

_APP = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"


def _app() -> AppTest:
    app = AppTest.from_file(str(_APP), default_timeout=30)
    app.run()
    assert not app.exception
    return app


def test_load_without_a_file_shows_a_clear_error() -> None:
    app = _app()
    assert app.title[0].value == "PCAP Dashboard"
    assert app.button[0].label == "Load capture"

    app.button[0].click().run()

    assert not app.exception
    assert app.error
    assert "PCAP file not found" in app.error[0].value


def test_missing_typed_path_uses_the_loader_error(tmp_path: Path) -> None:
    app = _app()
    app.text_input[0].set_value(str(tmp_path / "missing.pcap")).run()
    app.button[0].click().run()

    assert not app.exception
    assert "PCAP file not found" in app.error[0].value
    assert "missing.pcap" in app.error[0].value


def test_summary_renders_packet_count_without_charts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    summary = CaptureSummary(
        packet_count=4,
        start_time=1_700_000_000.0,
        end_time=1_700_000_002.5,
        duration_seconds=2.5,
        top_endpoints=(EndpointCount("10.0.0.8", 4),),
        top_protocols=(ProtocolCount("DNS", 4),),
    )

    def fake_load(self: PcapLoader, path: Path, top_n: int = 10) -> CaptureSummary:
        assert Path(path) == tmp_path / "demo.pcap"
        return summary

    monkeypatch.setattr(PcapLoader, "load_summary", fake_load)
    app = _app()
    app.text_input[0].set_value(str(tmp_path / "demo.pcap")).run()
    app.button[0].click().run()

    assert not app.exception
    assert not app.error
    labels = {metric.label: metric.value for metric in app.metric}
    assert labels["Packets"] == "4"
    assert labels["Duration (seconds)"] == "2.500"
    page = " ".join(getattr(item, "value", "") for item in app.markdown)
    assert "10.0.0.8" in page or _table_text(app).find("10.0.0.8") >= 0
    assert "DNS" in _table_text(app) or "DNS" in page


def _table_text(app: AppTest) -> str:
    chunks: list[str] = []
    for table in list(app.table) + list(app.dataframe):
        chunks.append(str(table.value))
    return "\n".join(chunks)
