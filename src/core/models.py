"""Plain records shared by the loader, analyzers, and UI.

Why dataclasses and not pyshark objects: every later stage (HTTP matching,
flow features, AI context) must run on values we can construct in tests
without tshark. A second capture backend can fill the same types.
"""

from __future__ import annotations

from dataclasses import dataclass


def _check_confidence(value: float) -> None:
    """Confidence is a 0–1 score so the UI can show how sure a match was."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("confidence must be a number between 0 and 1")
    if not 0.0 <= float(value) <= 1.0:
        raise ValueError("confidence must be a number between 0 and 1")


@dataclass(frozen=True)
class PacketRecord:
    """One packet reduced to the fields the rest of the app may see.

    Ports and IPs stay optional because non-IP frames (for example ARP)
    still count toward the capture size and the protocol list.

    HTTP fields stay empty unless the packet carried an HTTP request or
    status line. TLS on port 443 does not fill them, so the matcher cannot
    invent a transaction from the port alone.
    """

    frame_number: int
    timestamp: float
    length: int
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    method: str | None = None
    host: str | None = None
    uri: str | None = None
    status_code: int | None = None
    http_direction: str | None = None
    # V2 (task 2) flow fields. All optional, so V1 code and tests that build
    # records without them keep working.
    transport: str | None = None
    ip_length: int | None = None
    payload_length: int | None = None
    tcp_flags: int | None = None
    stream_index: int | None = None
    payload_text: str | None = None


@dataclass(frozen=True)
class EndpointCount:
    """How often an IP appears as a source or a destination."""

    ip: str
    packets: int


@dataclass(frozen=True)
class ProtocolCount:
    """How many packets tshark's highest layer labeled with this protocol."""

    protocol: str
    packets: int


@dataclass(frozen=True)
class CaptureSummary:
    """Overview numbers for one capture.

    Times are Unix seconds taken from the packets, not from the wall clock.
    Duration is end minus start so a one-packet capture is 0 seconds.
    """

    packet_count: int
    start_time: float
    end_time: float
    duration_seconds: float
    top_endpoints: tuple[EndpointCount, ...]
    top_protocols: tuple[ProtocolCount, ...]


@dataclass(frozen=True)
class Evidence:
    """A claim tied to a Wireshark frame number.

    Why frame_number is required: the course grades explanations that can
    be checked in the capture, not bare sentences.
    """

    frame_number: int
    detail: str

    def __post_init__(self) -> None:
        if self.frame_number < 1:
            raise ValueError("evidence frame_number must be a Wireshark frame (>= 1)")
        if not self.detail.strip():
            raise ValueError("evidence detail must not be empty")


@dataclass(frozen=True)
class HTTPTransaction:
    """One HTTP request and the response that belongs to it, when we found one.

    `src_ip` / `src_port` are the client. `dst_ip` / `dst_port` are the server.
    `confidence` is 1 when a later response reversed this request's TCP
    4-tuple. A request with no such response keeps confidence below 1 and
    leaves status, response time, and response frame empty.
    """

    method: str | None = None
    host: str | None = None
    uri: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    status_code: int | None = None
    response_time_ms: float | None = None
    request_frame: int | None = None
    response_frame: int | None = None
    confidence: float = 0.0

    def __post_init__(self) -> None:
        _check_confidence(self.confidence)


@dataclass(frozen=True)
class Flow:
    """One conversation between two endpoints (task 2).

    Identity: transport + the two (IP, port) endpoints, in either order (a
    bidirectional 5-tuple). A new TCP SYN on a tuple whose previous
    connection already ended starts a new flow, so a reused port is not
    merged into the old connection.

    `client_*` opened the conversation and `server_*` answered.
    `client_rule` records how that was decided ("SYN", "SYN-ACK",
    "well-known port", "ephemeral port", "first packet"), so the UI can say
    how sure the direction is.
    """

    flow_id: int
    transport: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    client_rule: str
    packets: tuple[PacketRecord, ...]

    @property
    def start_time(self) -> float:
        return self.packets[0].timestamp

    @property
    def end_time(self) -> float:
        return self.packets[-1].timestamp

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def duration_seconds(self) -> float:
        return self.end_time - self.start_time

    def direction(self, packet: PacketRecord) -> int:
        """+1 when the client sent `packet`, -1 when the server did."""
        if (packet.src_ip, packet.src_port) == (self.client_ip, self.client_port):
            return 1
        return -1

    @property
    def label(self) -> str:
        return (
            f"#{self.flow_id} {self.transport} {self.client_ip}:{self.client_port}"
            f" -> {self.server_ip}:{self.server_port} ({self.packet_count} packets)"
        )


@dataclass(frozen=True)
class AnalysisResult:
    """What one analyzer returns to the UI.

    `evidence` is empty when the analyzer has nothing to defend yet.
    `transactions` is filled by the HTTP matcher and stays empty for other
    analyzers. Visuals are built separately so a result can be tested
    without Plotly.
    """

    analyzer_name: str
    summary: str
    evidence: tuple[Evidence, ...] = ()
    confidence: float = 0.0
    transactions: tuple[HTTPTransaction, ...] = ()
    flows: tuple["Flow", ...] = ()

    def __post_init__(self) -> None:
        _check_confidence(self.confidence)
        if not self.analyzer_name.strip():
            raise ValueError("analyzer_name must not be empty")


@dataclass(frozen=True)
class VisualizationSpec:
    """A chart description, not a drawn figure.

    Why the analyzer does not build a Plotly object: the UI owns rendering.
    `kind` is a short name such as "response_time".
    """

    title: str
    kind: str
    data: tuple[tuple[str, str | int | float], ...] = ()
