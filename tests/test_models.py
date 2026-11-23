"""Dataclass contracts the later matcher and UI will share."""

import pytest

from src.core.models import (
    AnalysisResult,
    Evidence,
    HTTPTransaction,
    PacketRecord,
)


def test_packet_record_allows_non_ip_frames() -> None:
    record = PacketRecord(frame_number=1, timestamp=1.5, length=42)
    assert record.src_ip is None
    assert record.dst_ip is None
    assert record.protocol is None
    assert record.method is None
    assert record.http_direction is None


def test_http_transaction_has_the_fields_a_matcher_must_fill() -> None:
    transaction = HTTPTransaction(
        method="GET",
        host="example.com",
        uri="/get",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=54321,
        dst_port=80,
        status_code=200,
        response_time_ms=12.5,
        request_frame=4,
        response_frame=6,
        confidence=0.9,
    )
    assert transaction.method == "GET"
    assert transaction.host == "example.com"
    assert transaction.uri == "/get"
    assert transaction.src_ip == "10.0.0.1"
    assert transaction.dst_ip == "10.0.0.2"
    assert transaction.src_port == 54321
    assert transaction.dst_port == 80
    assert transaction.status_code == 200
    assert transaction.response_time_ms == 12.5
    assert transaction.request_frame == 4
    assert transaction.response_frame == 6
    assert transaction.confidence == 0.9


def test_unmatched_transaction_defaults_to_unknown() -> None:
    transaction = HTTPTransaction()
    assert transaction.method is None
    assert transaction.response_frame is None
    assert transaction.confidence == 0.0


@pytest.mark.parametrize("confidence", [-0.1, 1.1, True])
def test_confidence_must_be_between_zero_and_one(confidence: float) -> None:
    with pytest.raises(ValueError, match="confidence"):
        HTTPTransaction(confidence=confidence)
    with pytest.raises(ValueError, match="confidence"):
        AnalysisResult(analyzer_name="http", summary="ok", confidence=confidence)


def test_evidence_requires_a_real_frame() -> None:
    evidence = Evidence(frame_number=3, detail="status 200")
    assert evidence.detail == "status 200"
    with pytest.raises(ValueError, match="frame_number"):
        Evidence(frame_number=0, detail="missing")
    with pytest.raises(ValueError, match="detail"):
        Evidence(frame_number=1, detail="  ")
