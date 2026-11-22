"""Answer a free-text question from the JSON context.

The stub is the default. Tests and the page call it with no API key.
`answer_with_api` is optional and only runs when a caller asks for it.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# "frame 13" and "frame #13". The number has to be a token so "frame 130"
# is not also "frame 13".
_FRAME_RE = re.compile(r"\bframe\s+#?\s*(\d+)\b", re.IGNORECASE)
# A path in the question, stopping before the sentence's question mark.
# "/" alone is the site root. The first alternative needs a character after
# the slash, so the second one is what matches "for /?".
_URI_RE = re.compile(r"(/[^\s?,]+|/)")
_HOST_LABEL_RE = re.compile(
    r"\bhost\s+([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b",
    re.IGNORECASE,
)
_DOMAIN_RE = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE)

# The model is told to stay inside the JSON. Temperature 0 is set on the
# call so two clicks on the same question do not drift.
_SYSTEM_PROMPT = (
    "Answer the question using only the JSON context. "
    "The context is a capture summary, HTTP transactions, and evidence frames. "
    "No capture file is available. "
    "If the context does not support the question, say so and use an empty evidence_frames list. "
    "Never invent a frame number. "
    "Reply with a JSON object with keys text, evidence_frames, and confidence. "
    "confidence is a number from 0 to 1."
)


@dataclass(frozen=True)
class Answer:
    """Text plus the frames that support it.

    evidence_frames stays empty when the context cannot support the
    question. Filling in a plausible frame would be a wrong answer.
    """

    text: str
    evidence_frames: tuple[int, ...]
    confidence: float

    def __post_init__(self) -> None:
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise ValueError("confidence must be a number between 0 and 1")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be a number between 0 and 1")
        for frame in self.evidence_frames:
            if isinstance(frame, bool) or not isinstance(frame, int) or frame < 1:
                raise ValueError("evidence frame must be a Wireshark frame (>= 1)")


def answer_question(
    question: str,
    context: Mapping[str, Any],
    *,
    selected_request_frame: int | None = None,
) -> Answer:
    """Answer from `context` only. This function does not read an API key."""
    text = " ".join(question.split())
    if not text:
        return _unsupported("The context does not support this question.")
    transactions = _transactions(context)
    kind = _classify(text)
    if kind == "slowest":
        return _answer_slowest(transactions)
    if kind == "status":
        return _answer_status(text, transactions, selected_request_frame)
    if kind == "count":
        return _answer_count(text, transactions)
    if kind == "method":
        return _answer_method(text, transactions, selected_request_frame)
    if kind == "stream":
        return _answer_stream(text, transactions, selected_request_frame)
    return _unsupported("The context does not support this question.")


def answer_with_api(
    question: str,
    context: Mapping[str, Any],
    *,
    selected_request_frame: int | None = None,
    client: Any | None = None,
) -> Answer:
    """Call the API when a key or a client is supplied. Otherwise use the stub.

    The body is the JSON context. A frame the model names that is not in
    the context drops the whole reply, so a made-up frame never reaches the UI.
    """
    if client is None:
        api_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if not api_key:
            return answer_question(
                question,
                context,
                selected_request_frame=selected_request_frame,
            )
        # Imported here so the stub path does not need the package.
        from openai import OpenAI

        client = OpenAI(api_key=api_key)

    model = os.environ.get("OPENAI_MODEL", "").strip() or "gpt-4o-mini"
    body = {
        "question": question,
        "selected_request_frame": selected_request_frame,
        "context": context,
    }
    try:
        response = client.chat.completions.create(
            model=model,
            temperature=0,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(body, ensure_ascii=False)},
            ],
        )
        content = response.choices[0].message.content or ""
    except Exception:
        # Transport and API errors are not evidence. Leave the frames empty
        # rather than guessing from the exception text.
        return Answer(
            text="The API call failed. No frame was taken from it.",
            evidence_frames=(),
            confidence=0.0,
        )
    return _answer_from_model(content, context)


def _classify(question: str) -> str:
    text = question.lower()
    if "slowest" in text:
        return "slowest"
    if "status" in text:
        return "status"
    if "how many" in text or "number of requests" in text:
        return "count"
    # Method/URI before the stream check: "what is the method" is not
    # "what happened", but both start with "what".
    if "method" in text or "uri" in text:
        return "method"
    if "what happened" in text or "stream" in text or "selected" in text:
        return "stream"
    return "unsupported"


def _answer_slowest(transactions: Sequence[Mapping[str, Any]]) -> Answer:
    # A missing response_time_ms used to be treated as infinite, so an
    # unanswered request beat every request that actually had a time.
    # Only measured times compete. A missing time is left out, not scored.
    measured: list[tuple[Mapping[str, Any], float]] = []
    for tx in transactions:
        timing = _measured_time(tx)
        if timing is not None:
            measured.append((tx, timing))
    if not measured:
        return _unsupported(
            "The context does not support this question. No response time was measured."
        )
    slowest_time = max(timing for _, timing in measured)
    winners = [tx for tx, timing in measured if timing == slowest_time]
    winners.sort(key=lambda tx: _request_frame(tx) or 0)
    chosen = winners[0]
    text = f"The slowest request is {_label(chosen)}, {slowest_time:.3f} ms."
    confidence = _confidence(chosen)
    if len(winners) > 1:
        text += f" {len(winners)} requests share that time; this is the earliest frame."
        confidence = 0.5
    return Answer(text, _frames(chosen), confidence)


def _answer_status(
    question: str,
    transactions: Sequence[Mapping[str, Any]],
    selected_request_frame: int | None,
) -> Answer:
    chosen, reason = _select(question, transactions, selected_request_frame)
    if reason is not None:
        return _unsupported(reason)
    assert chosen is not None
    if len(chosen) != 1:
        # Two rows can share a URI. Reporting the first status would
        # attach the wrong code, so the question stays unanswered.
        return _unsupported(
            "The context does not support this question. "
            "More than one transaction matches, so there is no single status code."
        )
    tx = chosen[0]
    status = tx.get("status_code")
    if not isinstance(status, int) or isinstance(status, bool):
        request = _request_frame(tx)
        evidence = (request,) if request is not None else ()
        return Answer(
            f"{_label(tx)} has no matched response, so the context has no status code for it.",
            evidence,
            min(0.5, _confidence(tx)),
        )
    return Answer(
        f"{_label(tx)} returned status {status}.",
        _frames(tx),
        _confidence(tx),
    )


def _answer_count(question: str, transactions: Sequence[Mapping[str, Any]]) -> Answer:
    host = _host_in_question(question)
    if host is None:
        return _unsupported(
            "The context does not support this question. It does not name a host."
        )
    # Exact host after case-folding. "example.com" must not count
    # "api.example.com"; the extra label is a different host.
    matched = [tx for tx in transactions if _same_host(tx.get("host"), host)]
    frames: list[int] = []
    for tx in matched:
        frame = _request_frame(tx)
        if frame is not None:
            frames.append(frame)
    noun = "request" if len(matched) == 1 else "requests"
    shown = matched[0].get("host") if matched else host
    # The count is arithmetic over the rows we were given, so match
    # confidence does not lower it.
    return Answer(f"{len(matched)} {noun} to {shown}.", tuple(frames), 1.0)


def _answer_method(
    question: str,
    transactions: Sequence[Mapping[str, Any]],
    selected_request_frame: int | None,
) -> Answer:
    frame = _frame_in_question(question)
    if frame is None and _wants_selected(question):
        frame = selected_request_frame
    if frame is None:
        return _unsupported(
            "The context does not support this question. It does not name a frame."
        )
    owners = [tx for tx in transactions if frame in _frames(tx)]
    if not owners:
        return _unsupported(
            "The context does not support this question. "
            "That frame is not a request or response in the context."
        )
    tx = owners[0]
    method = tx.get("method")
    uri = tx.get("uri")
    if not isinstance(method, str) or not method or not isinstance(uri, str) or not uri:
        return Answer(
            f"Frame {frame} does not have both a method and a URI in the context.",
            _frames(tx),
            min(0.4, _confidence(tx)),
        )
    # A response frame does not repeat the request line. The method and URI
    # are the ones on the transaction that already owns this frame.
    return Answer(f"Frame {frame} is {method} {uri}.", _frames(tx), _confidence(tx))


def _answer_stream(
    question: str,
    transactions: Sequence[Mapping[str, Any]],
    selected_request_frame: int | None,
) -> Answer:
    chosen, reason = _select(question, transactions, selected_request_frame)
    if reason is not None:
        return _unsupported(reason)
    assert chosen is not None
    if not chosen:
        return _unsupported(
            "The context does not support this question. No stream matches."
        )
    anchor = chosen[0]
    keys = {_stream_key(tx) for tx in chosen}
    if len(keys) != 1:
        return _unsupported(
            "The context does not support this question. "
            "The match covers more than one stream."
        )
    key = _stream_key(anchor)
    if key is None:
        group = [anchor]
    else:
        group = [tx for tx in transactions if _stream_key(tx) == key]
    sentences = [_describe(tx) for tx in group]
    frames: list[int] = []
    for tx in group:
        for item in _frames(tx):
            if item not in frames:
                frames.append(item)
    # The reply is one paragraph, so it is only as sure as the weakest row.
    confidence = min(_confidence(tx) for tx in group)
    return Answer(f"On {_stream_label(anchor)}: " + " ".join(sentences), tuple(frames), confidence)


def _select(
    question: str,
    transactions: Sequence[Mapping[str, Any]],
    selected_request_frame: int | None,
) -> tuple[list[Mapping[str, Any]] | None, str | None]:
    """Pick rows the question named. The reason is set when we should refuse."""
    frame = _frame_in_question(question)
    if frame is not None:
        found = [tx for tx in transactions if frame in _frames(tx)]
        if not found:
            return None, (
                "The context does not support this question. "
                "That frame is not a request or response in the context."
            )
        return found, None
    uri = _uri_in_question(question)
    if uri is not None:
        found = [tx for tx in transactions if tx.get("uri") == uri]
        if not found:
            return None, (
                "The context does not support this question. "
                "That URI is not on a transaction."
            )
        return found, None
    if _wants_selected(question):
        if selected_request_frame is None:
            return None, (
                "The context does not support this question. No transaction is selected."
            )
        found = [tx for tx in transactions if selected_request_frame in _frames(tx)]
        if not found:
            return None, (
                "The context does not support this question. "
                "The selected frame is not a request or response in the context."
            )
        return found, None
    return None, (
        "The context does not support this question. "
        "Name a frame or a URI so one transaction can be chosen."
    )


def _answer_from_model(content: str, context: Mapping[str, Any]) -> Answer:
    try:
        payload = json.loads(content)
    except json.JSONDecodeError:
        return Answer(
            text="The API reply was not JSON, so it was discarded.",
            evidence_frames=(),
            confidence=0.0,
        )
    if not isinstance(payload, dict):
        return Answer(
            text="The API reply was not a JSON object, so it was discarded.",
            evidence_frames=(),
            confidence=0.0,
        )
    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        return Answer(
            text="The API reply had no answer text, so it was discarded.",
            evidence_frames=(),
            confidence=0.0,
        )
    raw_frames = payload.get("evidence_frames", [])
    if not isinstance(raw_frames, list):
        return Answer(
            text="The API reply cited frames in an unexpected shape, so it was discarded.",
            evidence_frames=(),
            confidence=0.0,
        )
    known = _known_frames(context)
    frames: list[int] = []
    for item in raw_frames:
        frame = _as_frame(item)
        if frame is None or frame not in known:
            # One unknown frame is enough to reject. Keeping the rest would
            # still publish a reply that mixed in a frame we do not have.
            return Answer(
                text="The API reply cited a frame that is not in the context, so it was discarded.",
                evidence_frames=(),
                confidence=0.0,
            )
        if frame not in frames:
            frames.append(frame)
    confidence = _clamp_confidence(payload.get("confidence", 0.0))
    return Answer(text.strip(), tuple(frames), confidence)


def _known_frames(context: Mapping[str, Any]) -> set[int]:
    found: set[int] = set()
    for tx in _transactions(context):
        found.update(_frames(tx))
    analysis = context.get("analysis")
    if isinstance(analysis, dict):
        evidence = analysis.get("evidence")
        if isinstance(evidence, list):
            for item in evidence:
                if not isinstance(item, dict):
                    continue
                frame = _as_frame(item.get("frame_number"))
                if frame is not None:
                    found.add(frame)
    return found


def _transactions(context: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    raw = context.get("transactions")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, Mapping)]


def _unsupported(reason: str) -> Answer:
    return Answer(reason, (), 0.0)


def _measured_time(tx: Mapping[str, Any]) -> float | None:
    value = tx.get("response_time_ms")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _request_frame(tx: Mapping[str, Any]) -> int | None:
    return _as_frame(tx.get("request_frame"))


def _frames(tx: Mapping[str, Any]) -> tuple[int, ...]:
    frames: list[int] = []
    for key in ("request_frame", "response_frame"):
        frame = _as_frame(tx.get(key))
        if frame is not None and frame not in frames:
            frames.append(frame)
    return tuple(frames)


def _as_frame(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 1:
        return value
    if isinstance(value, float) and value.is_integer() and value >= 1:
        return int(value)
    return None


def _confidence(tx: Mapping[str, Any]) -> float:
    value = tx.get("confidence")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return _clamp_confidence(value)


def _clamp_confidence(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    number = float(value)
    if number < 0.0 or number > 1.0:
        return 0.0
    return number


def _label(tx: Mapping[str, Any]) -> str:
    method = tx.get("method") if isinstance(tx.get("method"), str) else "HTTP"
    uri = tx.get("uri") if isinstance(tx.get("uri"), str) else ""
    target = f"{method} {uri}".strip()
    host = tx.get("host")
    if isinstance(host, str) and host:
        return f"{target} to {host}"
    return target


def _describe(tx: Mapping[str, Any]) -> str:
    method = tx.get("method") if isinstance(tx.get("method"), str) else "HTTP"
    uri = tx.get("uri") if isinstance(tx.get("uri"), str) else ""
    label = f"{method} {uri}".strip()
    status = tx.get("status_code")
    if not isinstance(status, int) or isinstance(status, bool):
        return f"{label} has no matched response (frame {_request_frame(tx)})."
    timing = _measured_time(tx)
    timing_text = f" in {timing:.3f} ms" if timing is not None else ""
    return (
        f"{label} returned {status}{timing_text} "
        f"(request frame {_request_frame(tx)}, response frame {_as_frame(tx.get('response_frame'))})."
    )


def _stream_key(tx: Mapping[str, Any]) -> tuple[str, int, str, int] | None:
    src_ip = tx.get("src_ip")
    dst_ip = tx.get("dst_ip")
    src_port = tx.get("src_port")
    dst_port = tx.get("dst_port")
    if not isinstance(src_ip, str) or not isinstance(dst_ip, str):
        return None
    if isinstance(src_port, bool) or not isinstance(src_port, int):
        return None
    if isinstance(dst_port, bool) or not isinstance(dst_port, int):
        return None
    return (src_ip, src_port, dst_ip, dst_port)


def _stream_label(tx: Mapping[str, Any]) -> str:
    key = _stream_key(tx)
    if key is None:
        return "an unknown stream"
    src_ip, src_port, dst_ip, dst_port = key
    return f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}"


def _same_host(value: object, host: str) -> bool:
    if not isinstance(value, str):
        return False
    return value.rstrip(".").lower() == host


def _host_in_question(question: str) -> str | None:
    labeled = _HOST_LABEL_RE.search(question)
    if labeled:
        return labeled.group(1).rstrip(".").lower()
    match = _DOMAIN_RE.search(question)
    if match:
        return match.group(1).rstrip(".").lower()
    return None


def _uri_in_question(question: str) -> str | None:
    match = _URI_RE.search(question)
    if match is None:
        return None
    return match.group(1)


def _frame_in_question(question: str) -> int | None:
    match = _FRAME_RE.search(question)
    if match is None:
        return None
    return int(match.group(1))


def _wants_selected(question: str) -> bool:
    text = question.lower()
    return "selected" in text or "this stream" in text or "this transaction" in text
