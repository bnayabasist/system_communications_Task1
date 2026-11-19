"""Loader error paths and summary math, without a real capture file."""

from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest

from src.core.models import PacketRecord, ProtocolCount
from src.core.pcap_loader import (
    EmptyCaptureError,
    PcapFileNotFoundError,
    PcapLoadError,
    PcapLoader,
    TsharkNotInstalledError,
    packet_to_record,
    summarize_packets,
)


def _block_tshark(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(explicit_path: str | None = None) -> str:
        raise AssertionError("tshark should not be queried for this path")

    monkeypatch.setattr("src.core.pcap_loader.resolve_tshark_executable", fail)


def test_missing_file_is_reported_before_tshark(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_tshark(monkeypatch)
    missing = Path("/tmp/pcap-dashboard-missing-capture.pcap")
    with pytest.raises(PcapFileNotFoundError, match="PCAP file not found"):
        PcapLoader().load_summary(missing)


def test_directory_is_not_a_capture(tmp_path: Path) -> None:
    with pytest.raises(PcapFileNotFoundError, match="PCAP file not found"):
        PcapLoader().load_summary(tmp_path)


def test_empty_file_is_an_empty_capture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _block_tshark(monkeypatch)
    capture = tmp_path / "empty.pcap"
    capture.write_bytes(b"")
    with pytest.raises(EmptyCaptureError, match="empty"):
        PcapLoader().load_summary(capture)


def test_capture_with_no_packets_is_empty(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "src.core.pcap_loader.resolve_tshark_executable",
        lambda explicit_path=None: "/fake/tshark",
    )
    monkeypatch.setattr(PcapLoader, "_read_packet_records", lambda self, path, exe: [])
    capture = tmp_path / "header-only.pcapng"
    capture.write_bytes(b"not-a-real-pcap")
    with pytest.raises(EmptyCaptureError, match="no packets"):
        PcapLoader().load_summary(capture)


def test_explicit_tshark_path_missing(tmp_path: Path) -> None:
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"not-empty")
    loader = PcapLoader(tshark_path=str(tmp_path / "missing-tshark"))
    with pytest.raises(TsharkNotInstalledError, match="tshark was not found"):
        loader.load_summary(capture)


def test_tshark_directory_without_binary(tmp_path: Path) -> None:
    folder = tmp_path / "wireshark"
    folder.mkdir()
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"not-empty")
    loader = PcapLoader(tshark_path=str(folder))
    with pytest.raises(TsharkNotInstalledError, match="tshark was not found"):
        loader.load_summary(capture)


def test_tshark_file_that_is_not_executable(tmp_path: Path) -> None:
    binary = tmp_path / "tshark"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o644)
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"not-empty")
    loader = PcapLoader(tshark_path=str(binary))
    with pytest.raises(TsharkNotInstalledError, match="not executable"):
        loader.load_summary(capture)


def test_path_search_failure_is_a_clear_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tshark_mod = pytest.importorskip("pyshark.tshark.tshark")

    def missing(tshark_path: str | None = None, process_name: str = "tshark") -> str:
        raise tshark_mod.TSharkNotFoundException("TShark not found")

    monkeypatch.setattr(tshark_mod, "get_process_path", missing)
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"not-empty")
    with pytest.raises(TsharkNotInstalledError, match="tshark is not installed or not on PATH"):
        PcapLoader().load_summary(capture)


def test_load_summary_uses_decoded_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    records = [
        PacketRecord(
            frame_number=1,
            timestamp=100.0,
            length=60,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="HTTP",
        ),
        PacketRecord(
            frame_number=2,
            timestamp=100.5,
            length=40,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            protocol="TCP",
        ),
        PacketRecord(
            frame_number=3,
            timestamp=101.0,
            length=40,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
            protocol="HTTP",
        ),
    ]
    monkeypatch.setattr(
        "src.core.pcap_loader.resolve_tshark_executable",
        lambda explicit_path=None: "/fake/tshark",
    )
    monkeypatch.setattr(
        PcapLoader, "_read_packet_records", lambda self, path, exe: list(records)
    )
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"not-empty")

    summary = PcapLoader().load_summary(capture)

    assert summary.packet_count == 3
    assert summary.start_time == 100.0
    assert summary.end_time == 101.0
    assert summary.duration_seconds == 1.0
    assert summary.top_protocols[0] == ProtocolCount("HTTP", 2)
    assert [(item.ip, item.packets) for item in summary.top_endpoints] == [
        ("10.0.0.1", 3),
        ("10.0.0.2", 2),
        ("10.0.0.3", 1),
    ]


def test_summary_math_on_unordered_and_non_ip_packets() -> None:
    summary = summarize_packets(
        [
            PacketRecord(
                frame_number=5,
                timestamp=5.0,
                length=10,
                src_ip="b.example",
                dst_ip="a.example",
                protocol="UDP",
            ),
            PacketRecord(
                frame_number=1,
                timestamp=1.0,
                length=10,
                src_ip="a.example",
                dst_ip="b.example",
                protocol="TCP",
            ),
            PacketRecord(frame_number=9, timestamp=3.0, length=10, protocol=None),
        ],
        top_n=1,
    )
    # Count is the number of records, not the highest frame number.
    assert summary.packet_count == 3
    assert summary.start_time == 1.0
    assert summary.end_time == 5.0
    assert summary.duration_seconds == 4.0
    # Equal counts break ties by name, then top_n keeps only the first.
    assert [(item.ip, item.packets) for item in summary.top_endpoints] == [
        ("a.example", 2)
    ]
    assert [(item.protocol, item.packets) for item in summary.top_protocols] == [
        ("TCP", 1)
    ]


def test_one_packet_capture_has_zero_duration() -> None:
    summary = summarize_packets(
        [PacketRecord(frame_number=1, timestamp=42.0, length=8, protocol="ARP")]
    )
    assert summary.duration_seconds == 0.0
    assert summary.top_endpoints == ()
    assert summary.top_protocols[0].protocol == "ARP"


def test_summarize_rejects_an_empty_sequence() -> None:
    with pytest.raises(EmptyCaptureError, match="empty"):
        summarize_packets([])


def test_packet_to_record_reads_pyshark_shaped_fields() -> None:
    class _Layer:
        def __init__(self, **fields: object) -> None:
            self._fields = fields

        def __getattr__(self, name: str) -> object:
            try:
                return self._fields[name]
            except KeyError as exc:
                raise AttributeError(name) from exc

    class _Packet:
        number = "7"
        sniff_timestamp = "1700000000.25"
        length = "80"
        highest_layer = "HTTP"
        ip = _Layer(src="10.1.1.1", dst="10.2.2.2")
        tcp = _Layer(srcport=["54321", "54321"], dstport="80")

        def __getattr__(self, name: str) -> object:
            raise AttributeError(name)

    record = packet_to_record(_Packet())
    assert record == PacketRecord(
        frame_number=7,
        timestamp=1700000000.25,
        length=80,
        src_ip="10.1.1.1",
        dst_ip="10.2.2.2",
        src_port=54321,
        dst_port=80,
        protocol="HTTP",
    )


def test_packet_to_record_keeps_frames_without_ip() -> None:
    class _Packet:
        number = 4
        sniff_timestamp = 10
        length = 60
        highest_layer = "ARP"

        def __getattr__(self, name: str) -> object:
            raise AttributeError(name)

    record = packet_to_record(_Packet())
    assert record.src_ip is None
    assert record.src_port is None
    assert record.protocol == "ARP"
    assert record.frame_number == 4
    assert record.method is None
    assert record.http_direction is None


def test_packet_to_record_copies_http_request_and_response_fields() -> None:
    class _Layer:
        def __init__(self, **fields: object) -> None:
            self._fields = fields

        def __getattr__(self, name: str) -> object:
            try:
                return self._fields[name]
            except KeyError as exc:
                raise AttributeError(name) from exc

    class _Request:
        number = 1
        sniff_timestamp = 10
        length = 90
        highest_layer = "HTTP"
        ip = _Layer(src="10.0.0.5", dst="93.184.216.34")
        tcp = _Layer(srcport="51000", dstport="80")
        http = _Layer(
            request_method="GET",
            host="example.com",
            request_uri="/get",
            request="1",
        )

        def __getattr__(self, name: str) -> object:
            raise AttributeError(name)

    request = packet_to_record(_Request())
    assert request.method == "GET"
    assert request.host == "example.com"
    assert request.uri == "/get"
    assert request.status_code is None
    assert request.http_direction == "request"

    class _AbsoluteUri:
        number = 3
        sniff_timestamp = 11
        length = 90
        highest_layer = "HTTP"
        ip = _Layer(src="10.0.0.5", dst="93.184.216.34")
        tcp = _Layer(srcport="51000", dstport="80")
        http = _Layer(
            request_method="GET",
            host="example.com",
            request_full_uri="http://example.com/full",
        )

        def __getattr__(self, name: str) -> object:
            raise AttributeError(name)

    absolute = packet_to_record(_AbsoluteUri())
    assert absolute.uri == "http://example.com/full"
    assert absolute.http_direction == "request"

    class _Response:
        number = 2
        sniff_timestamp = 10.2
        length = 80
        highest_layer = "HTTP"
        ip = _Layer(src="93.184.216.34", dst="10.0.0.5")
        tcp = _Layer(srcport="80", dstport="51000")
        http = _Layer(response_code="404", response="True")

        def __getattr__(self, name: str) -> object:
            raise AttributeError(name)

    response = packet_to_record(_Response())
    assert response.method is None
    assert response.uri is None
    assert response.status_code == 404
    assert response.http_direction == "response"


def test_reader_closes_capture_and_wraps_tshark_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    closed = {"value": False}

    class _BoomCapture:
        def __init__(self, *args: object, **kwargs: object) -> None:
            self.tshark_path = kwargs.get("tshark_path")

        def __iter__(self):  # type: ignore[no-untyped-def]
            raise RuntimeError("tshark exploded")

        def close(self) -> None:
            closed["value"] = True

    fake_pyshark = types.ModuleType("pyshark")
    fake_pyshark.FileCapture = _BoomCapture
    monkeypatch.setitem(sys.modules, "pyshark", fake_pyshark)
    monkeypatch.setattr(
        "src.core.pcap_loader.resolve_tshark_executable",
        lambda explicit_path=None: "/fake/tshark",
    )
    capture = tmp_path / "broken.pcap"
    capture.write_bytes(b"not-empty")

    with pytest.raises(PcapLoadError, match="Could not read capture"):
        PcapLoader().load_summary(capture)
    assert closed["value"] is True
