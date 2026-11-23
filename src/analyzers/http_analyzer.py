"""Match HTTP requests to responses on the reversed TCP 4-tuple."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Sequence

from src.core.analyzer_base import AnalyzerBase
from src.core.models import (
    AnalysisResult,
    Evidence,
    HTTPTransaction,
    PacketRecord,
    VisualizationSpec,
)

# A request we could read, but no later segment reversed its 4-tuple.
# Below 1 so the screen can mark the row as an uncertain match.
_UNMATCHED_CONFIDENCE = 0.5
_MATCHED_CONFIDENCE = 1.0

# Request direction: (client ip, client port, server ip, server port).
_FlowKey = tuple[str, int, str, int]


class HTTPAnalyzer(AnalyzerBase):
    """Build `HTTPTransaction` rows from packets the loader already decoded."""

    @property
    def name(self) -> str:
        return "http"

    def analyze(self, packets: Sequence[PacketRecord]) -> AnalysisResult:
        transactions = match_http_transactions(packets)
        if transactions:
            # One unanswered request means the capture is not fully paired.
            confidence = min(item.confidence for item in transactions)
        else:
            confidence = 0.0
        return AnalysisResult(
            analyzer_name=self.name,
            summary=_summary_text(len(packets), transactions),
            evidence=_evidence(transactions),
            confidence=confidence,
            transactions=transactions,
        )

    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        # The UI draws the figure. This is the same series, without colors.
        points: list[tuple[str, float]] = []
        for tx in result.transactions:
            if tx.response_time_ms is None:
                continue
            label = f"{tx.method or 'HTTP'} {tx.uri or ''} frame {tx.request_frame}".strip()
            points.append((label, tx.response_time_ms))
        if not points:
            return []
        return [
            VisualizationSpec(
                title="HTTP response time",
                kind="response_time",
                data=tuple(points),
            )
        ]


def match_http_transactions(
    packets: Sequence[PacketRecord],
) -> tuple[HTTPTransaction, ...]:
    """Pair HTTP requests with the response on the reversed TCP 4-tuple.

    Three rules, applied together:
    - Semantics: only packets marked request or response. A port is not enough.
    - Identity: the response swaps source and destination, IPs and ports.
    - Time: walk by timestamp, so a response can only close a request already
      seen. On one connection the oldest open request wins, because HTTP/1.1
      returns responses in request order, not by the smallest RTT.
    """
    pending: dict[_FlowKey, deque[PacketRecord]] = defaultdict(deque)
    found: list[HTTPTransaction] = []

    ordered = sorted(packets, key=lambda item: (item.timestamp, item.frame_number))
    for packet in ordered:
        if packet.http_direction == "request":
            key = _request_key(packet)
            if key is None:
                # Without all four addresses there is nothing to reverse later.
                found.append(_unmatched(packet))
            else:
                pending[key].append(packet)
            continue
        if packet.http_direction != "response":
            continue
        key = _response_key(packet)
        if key is None or not pending[key]:
            # A status line with no earlier request on that socket stays out
            # of the table: we would not know the method, host, or URI.
            continue
        request = pending[key].popleft()
        found.append(_matched(request, packet))

    # Anything left never saw a reversed tuple after it.
    for queue in pending.values():
        for request in queue:
            found.append(_unmatched(request))

    found.sort(key=lambda tx: tx.request_frame or 0)
    return tuple(found)


def _request_key(packet: PacketRecord) -> _FlowKey | None:
    if (
        packet.src_ip is None
        or packet.dst_ip is None
        or packet.src_port is None
        or packet.dst_port is None
    ):
        return None
    return (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)


def _response_key(packet: PacketRecord) -> _FlowKey | None:
    # The server answers from the request's destination, so the lookup key
    # is the request tuple, not the tuple as it appears on the response.
    if (
        packet.src_ip is None
        or packet.dst_ip is None
        or packet.src_port is None
        or packet.dst_port is None
    ):
        return None
    return (packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port)


def _matched(request: PacketRecord, response: PacketRecord) -> HTTPTransaction:
    return HTTPTransaction(
        method=request.method,
        host=request.host,
        uri=request.uri,
        src_ip=request.src_ip,
        dst_ip=request.dst_ip,
        src_port=request.src_port,
        dst_port=request.dst_port,
        status_code=response.status_code,
        response_time_ms=(response.timestamp - request.timestamp) * 1000.0,
        request_frame=request.frame_number,
        response_frame=response.frame_number,
        confidence=_MATCHED_CONFIDENCE,
    )


def _unmatched(request: PacketRecord) -> HTTPTransaction:
    return HTTPTransaction(
        method=request.method,
        host=request.host,
        uri=request.uri,
        src_ip=request.src_ip,
        dst_ip=request.dst_ip,
        src_port=request.src_port,
        dst_port=request.dst_port,
        status_code=None,
        response_time_ms=None,
        request_frame=request.frame_number,
        response_frame=None,
        confidence=_UNMATCHED_CONFIDENCE,
    )


def _summary_text(packet_count: int, transactions: Sequence[HTTPTransaction]) -> str:
    if packet_count == 0:
        return "No packets to match."
    if not transactions:
        return "No HTTP requests in this capture."
    matched = sum(1 for tx in transactions if tx.response_frame is not None)
    waiting = len(transactions) - matched
    return (
        f"HTTP transactions: {len(transactions)}. "
        f"Matched responses: {matched}. "
        f"Requests without a response: {waiting}."
    )


def _evidence(transactions: Sequence[HTTPTransaction]) -> tuple[Evidence, ...]:
    items: list[Evidence] = []
    for tx in transactions:
        if tx.request_frame is None or tx.request_frame < 1:
            continue
        label = f"{tx.method or 'HTTP'} {tx.uri or ''}".strip()
        if tx.response_frame is None:
            items.append(Evidence(tx.request_frame, f"{label} has no matching response"))
            continue
        items.append(Evidence(tx.request_frame, f"request {label}"))
        if tx.response_frame >= 1:
            status = tx.status_code if tx.status_code is not None else "?"
            items.append(Evidence(tx.response_frame, f"response status {status}"))
    return tuple(items)
