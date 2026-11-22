"""Five questions answered from fixture transactions. No capture file, no network."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.ai.context_builder import build_context
from src.ai.qa_service import answer_question, answer_with_api
from src.analyzers.http_analyzer import HTTPAnalyzer
from src.core.models import CaptureSummary, EndpointCount, PacketRecord, ProtocolCount
from src.core.pcap_loader import PcapLoader

_APP = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"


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
) -> PacketRecord:
    return PacketRecord(
        frame_number=frame,
        timestamp=timestamp,
        length=120,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="HTTP",
        method=method,
        host=host,
        uri=uri,
        status_code=status_code,
        http_direction=direction,
    )


def _fixture() -> tuple[CaptureSummary, tuple[PacketRecord, ...]]:
    """Two sockets. One request on the first socket never gets a response.

    Times are binary-exact differences so the millisecond text is stable:
    0.5 s is 500 ms, 0.25 s is 250 ms.
    """
    packets = (
        _packet(
            4,
            10.0,
            direction="request",
            method="GET",
            host="example.com",
            uri="/get",
        ),
        _packet(
            7,
            10.5,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=80,
            dst_port=50000,
            direction="response",
            status_code=200,
        ),
        _packet(
            9,
            11.0,
            direction="request",
            method="POST",
            host="example.com",
            uri="/hang",
        ),
        _packet(
            12,
            12.0,
            src_port=50001,
            direction="request",
            method="GET",
            host="api.example.com",
            uri="/v1",
        ),
        _packet(
            13,
            12.25,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=80,
            dst_port=50001,
            direction="response",
            status_code=404,
        ),
    )
    summary = CaptureSummary(
        packet_count=len(packets),
        start_time=10.0,
        end_time=12.25,
        duration_seconds=2.25,
        top_endpoints=(EndpointCount("10.0.0.1", 3), EndpointCount("10.0.0.2", 2)),
        top_protocols=(ProtocolCount("HTTP", 5),),
    )
    return summary, packets


def _context():
    summary, packets = _fixture()
    analysis = HTTPAnalyzer().analyze(packets)
    return build_context(summary, analysis.transactions, analysis)


def test_context_has_transactions_and_no_capture_file() -> None:
    context = _context()
    encoded = json.dumps(context)
    assert ".pcap" not in encoded
    assert ".pcapng" not in encoded
    for key, value in _walk(context):
        assert key not in {
            "path",
            "file",
            "filepath",
            "pcap_path",
            "pcap",
            "raw",
            "bytes",
            "payload",
        }
        assert not isinstance(value, (bytes, bytearray))
    assert context["capture"]["packet_count"] == 5
    assert [tx["request_frame"] for tx in context["transactions"]] == [4, 9, 12]
    evidence_frames = {item["frame_number"] for item in context["analysis"]["evidence"]}
    assert evidence_frames == {4, 7, 9, 12, 13}


def test_slowest_request_skips_a_missing_response_time() -> None:
    # The stub used to treat a missing response_time_ms as infinite, so the
    # unanswered POST on frame 9 looked slower than the GET that took 500 ms.
    # A missing time is not a measurement, so only timed transactions compete.
    answer = answer_question("Which request was the slowest?", _context())
    assert answer.text == "The slowest request is GET /get to example.com, 500.000 ms."
    assert answer.evidence_frames == (4, 7)
    assert answer.confidence == 1.0
    assert 9 not in answer.evidence_frames


def test_status_code_of_the_named_transaction() -> None:
    answer = answer_question("What status code was returned for /v1?", _context())
    assert answer.text == "GET /v1 to api.example.com returned status 404."
    assert answer.evidence_frames == (12, 13)
    assert answer.confidence == 1.0
    assert "200" not in answer.text


def test_status_code_of_the_root_uri() -> None:
    # "for /?" used to match no path. The slash needs a following character
    # in the first pattern, and "?" is not one, so the root page was refused.
    context = {
        "transactions": [
            {
                "method": "GET",
                "host": "www.httpforever.co.uk",
                "uri": "/",
                "status_code": 200,
                "response_time_ms": 174.183,
                "request_frame": 4848,
                "response_frame": 4893,
                "confidence": 1.0,
            }
        ]
    }
    answer = answer_question("What status code was returned for /?", context)
    assert answer.text == "GET / to www.httpforever.co.uk returned status 200."
    assert answer.evidence_frames == (4848, 4893)
    assert answer.confidence == 1.0


def test_request_count_for_a_host_is_exact() -> None:
    answer = answer_question(
        "How many requests were sent to host example.com?",
        _context(),
    )
    assert answer.text == "2 requests to example.com."
    assert answer.evidence_frames == (4, 9)
    assert answer.confidence == 1.0
    assert 12 not in answer.evidence_frames


def test_selected_stream_describes_only_that_socket() -> None:
    answer = answer_question(
        "What happened on the selected stream?",
        _context(),
        selected_request_frame=4,
    )
    assert answer.text == (
        "On 10.0.0.1:50000 -> 10.0.0.2:80: "
        "GET /get returned 200 in 500.000 ms (request frame 4, response frame 7). "
        "POST /hang has no matched response (frame 9)."
    )
    assert answer.evidence_frames == (4, 7, 9)
    assert answer.confidence == 0.5
    assert 12 not in answer.evidence_frames
    assert 13 not in answer.evidence_frames


def test_method_and_uri_of_a_response_frame() -> None:
    answer = answer_question("What are the method and URI of frame 13?", _context())
    assert answer.text == "Frame 13 is GET /v1."
    assert answer.evidence_frames == (12, 13)
    assert answer.confidence == 1.0


def test_unsupported_question_invents_no_frames() -> None:
    answer = answer_question("Who owns the capture?", _context())
    assert answer.text == "The context does not support this question."
    assert answer.evidence_frames == ()
    assert answer.confidence == 0.0


def test_unknown_frame_is_not_cited() -> None:
    answer = answer_question("What are the method and URI of frame 99?", _context())
    assert "does not support" in answer.text
    assert answer.evidence_frames == ()
    assert "99" not in answer.text


def test_stub_ignores_an_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")
    answer = answer_question("Which request was the slowest?", _context())
    assert answer.evidence_frames == (4, 7)


def test_api_without_a_key_uses_the_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    answer = answer_with_api("Which request was the slowest?", _context())
    assert answer.text == "The slowest request is GET /get to example.com, 500.000 ms."
    assert answer.evidence_frames == (4, 7)


def test_api_reply_keeps_frames_that_are_in_the_context() -> None:
    client = _FakeClient(
        json.dumps(
            {
                "text": "The slowest request is GET /get to example.com, 500.000 ms.",
                "evidence_frames": [4, 7],
                "confidence": 0.8,
            }
        )
    )
    answer = answer_with_api(
        "Which request was the slowest?",
        _context(),
        client=client,
    )
    assert answer.text == "The slowest request is GET /get to example.com, 500.000 ms."
    assert answer.evidence_frames == (4, 7)
    assert answer.confidence == 0.8


def test_api_reply_with_an_unknown_frame_is_discarded() -> None:
    client = _FakeClient(
        json.dumps(
            {
                "text": "Frame 99 was the slowest.",
                "evidence_frames": [99, 4],
                "confidence": 0.9,
            }
        )
    )
    answer = answer_with_api("Which request was the slowest?", _context(), client=client)
    assert answer.evidence_frames == ()
    assert answer.confidence == 0.0
    assert "99" not in answer.text
    body = client.kwargs["messages"][1]["content"]
    assert ".pcap" not in body
    assert "packet_count" in body


def test_question_box_shows_the_stub_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    summary, packets = _fixture()

    def fake_load(self: PcapLoader, path: Path, top_n: int = 10):
        return summary, packets

    monkeypatch.setattr(PcapLoader, "load_capture", fake_load)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    app = AppTest.from_file(str(_APP), default_timeout=30)
    app.run()
    app.text_input[0].set_value(str(tmp_path / "demo.pcap")).run()
    app.button[0].click().run()
    assert not app.exception
    app.text_input[1].set_value("Which request was the slowest?").run()
    app.button[1].click().run()
    assert not app.exception

    slowest = _answer_table(app)
    assert slowest is not None
    assert slowest["Answer"] == "The slowest request is GET /get to example.com, 500.000 ms."
    assert slowest["Evidence frames"] == "4, 7"
    assert slowest["Confidence"] == "1.00"

    # Default selection is the first row, request frame 4. The box has to
    # pass that frame through, or the stream question has nothing to describe.
    app.text_input[1].set_value("What happened on the selected stream?").run()
    app.button[1].click().run()
    assert not app.exception
    stream = _answer_table(app)
    assert stream is not None
    assert "POST /hang has no matched response" in stream["Answer"]
    assert stream["Evidence frames"] == "4, 7, 9"
    assert "12" not in stream["Evidence frames"]


class _FakeClient:
    """Stand-in for the OpenAI client. `create` records the body and returns JSON."""

    def __init__(self, content: str) -> None:
        self._content = content
        self.kwargs: dict[str, object] = {}
        self.chat = self

    @property
    def completions(self) -> _FakeClient:
        return self

    def create(self, **kwargs: object) -> _FakeResponse:
        self.kwargs = kwargs
        return _FakeResponse(self._content)


class _FakeResponse:
    def __init__(self, content: str) -> None:
        self.choices = [_FakeChoice(content)]


class _FakeChoice:
    def __init__(self, content: str) -> None:
        self.message = _FakeMessage(content)


class _FakeMessage:
    def __init__(self, content: str) -> None:
        self.content = content


def _answer_table(app: AppTest) -> dict[str, str] | None:
    for table in app.table:
        value = table.value
        if "Field" not in getattr(value, "columns", []):
            continue
        rows = {
            str(field): str(cell)
            for field, cell in zip(value["Field"].tolist(), value["Value"].tolist())
        }
        if "Answer" in rows and "Evidence frames" in rows:
            return rows
    return None


def _walk(value: object):
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key, inner
            yield from _walk(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _walk(inner)
