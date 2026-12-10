"""Streamlit smoke test: stats, HTTP table, and one chart."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.core.models import (
    CaptureSummary,
    EndpointCount,
    HTTPTransaction,
    PacketRecord,
    ProtocolCount,
)
from src.core.pcap_loader import PcapLoader
from src.ui.app import ERROR_BAR_COLOR, OK_BAR_COLOR, choose_chart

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


def test_summary_renders_packet_count(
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

    def fake_load(self: PcapLoader, path: Path, top_n: int = 10):
        assert Path(path) == tmp_path / "demo.pcap"
        return summary, ()

    monkeypatch.setattr(PcapLoader, "load_capture", fake_load)
    app = _app()
    app.text_input[0].set_value(str(tmp_path / "demo.pcap")).run()
    app.button[0].click().run()

    assert not app.exception
    assert not app.error
    labels = {metric.label: metric.value for metric in app.metric}
    assert labels["Packets"] == "4"
    assert labels["Duration (seconds)"] == "2.500"
    page = _page_text(app)
    assert "10.0.0.8" in page
    assert "DNS" in page
    assert "protocol mix" in page


def test_http_table_selects_a_transaction_and_marks_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    summary = CaptureSummary(
        packet_count=5,
        start_time=10.0,
        end_time=12.0,
        duration_seconds=2.0,
        top_endpoints=(EndpointCount("10.0.0.1", 3),),
        top_protocols=(ProtocolCount("HTTP", 5),),
    )
    packets = (
        PacketRecord(
            frame_number=1,
            timestamp=10.0,
            length=80,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=50000,
            dst_port=80,
            protocol="HTTP",
            method="GET",
            host="example.com",
            uri="/ok",
            http_direction="request",
        ),
        PacketRecord(
            frame_number=2,
            timestamp=10.2,
            length=80,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=80,
            dst_port=50000,
            protocol="HTTP",
            status_code=200,
            http_direction="response",
        ),
        PacketRecord(
            frame_number=3,
            timestamp=11.0,
            length=80,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=50000,
            dst_port=80,
            protocol="HTTP",
            method="GET",
            host="example.com",
            uri="/missing",
            http_direction="request",
        ),
        PacketRecord(
            frame_number=4,
            timestamp=11.4,
            length=80,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=80,
            dst_port=50000,
            protocol="HTTP",
            status_code=404,
            http_direction="response",
        ),
        PacketRecord(
            frame_number=5,
            timestamp=11.8,
            length=80,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=50000,
            dst_port=80,
            protocol="HTTP",
            method="POST",
            host="example.com",
            uri="/hang",
            http_direction="request",
        ),
    )

    def fake_load(self: PcapLoader, path: Path, top_n: int = 10):
        return summary, packets

    monkeypatch.setattr(PcapLoader, "load_capture", fake_load)
    app = _app()
    app.text_input[0].set_value(str(tmp_path / "http.pcap")).run()
    app.button[0].click().run()

    assert not app.exception
    frame = app.dataframe[0].value
    assert frame["Method"].tolist().count("GET") == 2
    assert "/missing" in frame["URI"].tolist()
    assert "404" in frame["Status"].tolist()
    assert "HTTP error" in frame["Flag"].tolist()
    assert "uncertain match" in frame["Flag"].tolist()
    # V2 adds "Select a flow" after the transaction picker; it stays first.
    assert [box.label for box in app.selectbox] == ["Select a transaction", "Select a flow"]
    assert any("404" in option for option in app.selectbox[0].options)

    app.selectbox[0].set_value(1).run()
    assert not app.exception
    assert any("HTTP status 404" in item.value for item in app.error)
    detail = _page_text(app)
    assert "example.com" in detail

    app.selectbox[0].set_value(2).run()
    assert not app.exception
    assert any("Uncertain match" in item.value for item in app.warning)


def test_status_400_and_above_is_a_red_bar() -> None:
    summary = CaptureSummary(
        packet_count=2,
        start_time=1.0,
        end_time=2.0,
        duration_seconds=1.0,
        top_endpoints=(),
        top_protocols=(ProtocolCount("HTTP", 2),),
    )
    ok = HTTPTransaction(
        method="GET",
        uri="/ok",
        status_code=200,
        response_time_ms=12.0,
        request_frame=1,
        response_frame=2,
        confidence=1.0,
    )
    bad = HTTPTransaction(
        method="GET",
        uri="/boom",
        status_code=500,
        response_time_ms=40.0,
        request_frame=3,
        response_frame=4,
        confidence=1.0,
    )
    caption, figure = choose_chart(summary, (ok, bad))
    assert "Red" in caption
    assert list(figure.data[0].marker.color) == [OK_BAR_COLOR, ERROR_BAR_COLOR]


def test_protocol_mix_when_the_capture_has_no_http() -> None:
    summary = CaptureSummary(
        packet_count=4,
        start_time=1.0,
        end_time=2.0,
        duration_seconds=1.0,
        top_endpoints=(),
        top_protocols=(ProtocolCount("DNS", 3), ProtocolCount("TCP", 1)),
    )
    caption, figure = choose_chart(summary, ())
    assert "protocol mix" in caption
    assert list(figure.data[0].labels) == ["DNS", "TCP"]
    assert list(figure.data[0].values) == [3, 1]


def _table_text(app: AppTest) -> str:
    chunks: list[str] = []
    for table in list(app.table) + list(app.dataframe):
        chunks.append(str(table.value))
    return "\n".join(chunks)


def _page_text(app: AppTest) -> str:
    chunks = [_table_text(app)]
    for collection_name in ("markdown", "caption", "text", "warning", "error", "info"):
        collection = getattr(app, collection_name, [])
        for item in collection:
            chunks.append(str(getattr(item, "value", "")))
    return "\n".join(chunks)
