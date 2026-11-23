"""HTTP request/response matching on PacketRecord lists. No capture file."""

from __future__ import annotations

import pytest

from src.analyzers.http_analyzer import HTTPAnalyzer
from src.core.models import PacketRecord


def _packet(
    frame: int,
    timestamp: float,
    *,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 50000,
    dst_port: int = 80,
    direction: str | None = None,
    method: str | None = None,
    host: str | None = None,
    uri: str | None = None,
    status_code: int | None = None,
    protocol: str = "HTTP",
) -> PacketRecord:
    return PacketRecord(
        frame_number=frame,
        timestamp=timestamp,
        length=100,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        method=method,
        host=host,
        uri=uri,
        status_code=status_code,
        http_direction=direction,
    )


def _response(
    frame: int,
    timestamp: float,
    *,
    status_code: int,
    src_port: int = 80,
    dst_port: int = 50000,
) -> PacketRecord:
    return _packet(
        frame,
        timestamp,
        src_ip="10.0.0.2",
        dst_ip="10.0.0.1",
        src_port=src_port,
        dst_port=dst_port,
        direction="response",
        status_code=status_code,
    )


def test_request_matches_the_reversed_tuple() -> None:
    request = _packet(
        4,
        10.0,
        direction="request",
        method="GET",
        host="example.com",
        uri="/get",
    )
    # Same timestamps would be ambiguous; this ACK sits between them and
    # must not become a transaction just because the 4-tuple matches.
    ack = _packet(5, 10.25, direction=None, protocol="TCP")
    other_socket = _response(6, 10.3, status_code=204, dst_port=50001)
    response = _response(7, 10.5, status_code=200)

    result = HTTPAnalyzer().analyze([response, ack, other_socket, request])

    assert len(result.transactions) == 1
    tx = result.transactions[0]
    assert tx.method == "GET"
    assert tx.host == "example.com"
    assert tx.uri == "/get"
    assert tx.src_ip == "10.0.0.1"
    assert tx.dst_ip == "10.0.0.2"
    assert tx.src_port == 50000
    assert tx.dst_port == 80
    assert tx.status_code == 200
    assert tx.response_time_ms == pytest.approx(500.0)
    assert tx.request_frame == 4
    assert tx.response_frame == 7
    assert tx.confidence == 1.0
    assert result.confidence == 1.0
    assert {item.frame_number for item in result.evidence} == {4, 7}
    specs = HTTPAnalyzer().get_visualizations(result)
    assert specs[0].kind == "response_time"
    assert specs[0].data[0][1] == pytest.approx(500.0)


def test_request_without_a_response_stays_uncertain() -> None:
    request = _packet(
        2,
        1.0,
        direction="request",
        method="POST",
        host="example.com",
        uri="/submit",
    )
    result = HTTPAnalyzer().analyze([request])
    assert len(result.transactions) == 1
    tx = result.transactions[0]
    assert tx.method == "POST"
    assert tx.host == "example.com"
    assert tx.uri == "/submit"
    assert tx.status_code is None
    assert tx.response_time_ms is None
    assert tx.response_frame is None
    assert tx.request_frame == 2
    assert tx.confidence < 1
    assert result.confidence < 1
    assert {item.frame_number for item in result.evidence} == {2}
    assert HTTPAnalyzer().get_visualizations(result) == []


def test_two_requests_and_one_response_pair_the_oldest() -> None:
    first = _packet(1, 1.0, direction="request", method="GET", uri="/a")
    second = _packet(2, 1.25, direction="request", method="GET", uri="/b")
    # The response is closer in time to /b. HTTP still answers /a first.
    response = _response(3, 1.5, status_code=200)

    result = HTTPAnalyzer().analyze([second, response, first])

    assert len(result.transactions) == 2
    by_uri = {tx.uri: tx for tx in result.transactions}
    assert by_uri["/a"].response_frame == 3
    assert by_uri["/a"].status_code == 200
    assert by_uri["/a"].confidence == 1
    assert by_uri["/a"].response_time_ms == pytest.approx(500.0)
    assert by_uri["/b"].response_frame is None
    assert by_uri["/b"].status_code is None
    assert by_uri["/b"].response_time_ms is None
    assert by_uri["/b"].confidence < 1
    assert {item.frame_number for item in result.evidence} == {1, 2, 3}


def test_https_without_http_fields_is_not_a_transaction() -> None:
    packets = [
        _packet(1, 1.0, dst_port=443, protocol="TLS", direction=None),
        _packet(
            2,
            1.2,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=443,
            dst_port=50000,
            protocol="TLS",
            direction=None,
        ),
    ]
    result = HTTPAnalyzer().analyze(packets)
    assert result.transactions == ()
    assert result.evidence == ()
    assert result.confidence == 0
    assert "No HTTP" in result.summary


def test_empty_packet_list() -> None:
    result = HTTPAnalyzer().analyze([])
    assert result.transactions == ()
    assert result.evidence == ()
    assert result.confidence == 0
    assert result.summary == "No packets to match."


def test_response_earlier_than_the_request_does_not_match() -> None:
    response = _response(1, 5.0, status_code=200)
    request = _packet(2, 6.0, direction="request", method="GET", uri="/late")
    result = HTTPAnalyzer().analyze([request, response])
    assert len(result.transactions) == 1
    assert result.transactions[0].response_frame is None
    assert result.transactions[0].status_code is None
    assert result.transactions[0].confidence < 1


def test_error_status_still_matches() -> None:
    request = _packet(8, 3.0, direction="request", method="GET", uri="/missing")
    response = _response(9, 3.5, status_code=404)
    result = HTTPAnalyzer().analyze([request, response])
    tx = result.transactions[0]
    assert tx.status_code == 404
    assert tx.confidence == 1
    assert tx.response_time_ms == pytest.approx(500.0)
