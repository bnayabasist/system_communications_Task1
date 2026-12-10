"""V2 flow analyzer (task 2): flows, direction, and per-flow features.

Definitions (also shown on the screen and in the README):

* Flow = transport (TCP / UDP) + the two (IP, port) endpoints, in either
  order. A TCP SYN on a tuple whose connection already closed (FIN or RST
  seen) starts a new flow. Packets without ports (ARP, ICMP) belong to no flow.
* Client = the side that sent the SYN (or received the SYN-ACK). Without a
  handshake in the capture: the side using a well-known port (< 1024) is
  the server; otherwise the higher (ephemeral) port is the client; on a tie,
  whoever sent first.
* Direction: +1 client to server, -1 server to client, 0 = padding.
* Features look at the first 30 packets of a flow. Size = IP total length
  (falls back to the frame length when the record has no IP length),
  including packets with no payload (bare ACKs). With fewer than 30
  packets the vectors are padded with 0 (size 0, direction 0, IAT 0) and
  `real_packets` says how many are real.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Sequence
from dataclasses import dataclass, field

from src.core.analyzer_base import AnalyzerBase
from src.core.models import AnalysisResult, Evidence, Flow, PacketRecord, VisualizationSpec

FEATURE_WINDOW = 30
_SYN, _ACK, _FIN, _RST = 0x02, 0x10, 0x01, 0x04


# ------------------------------------------------------------------ flows --
def _endpoints(packet: PacketRecord) -> tuple[tuple[str, int], tuple[str, int]] | None:
    if None in (packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port):
        return None
    return (packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)  # type: ignore[return-value]


def _transport(packet: PacketRecord) -> str:
    if packet.transport:
        return packet.transport.upper()
    # Records built before V2 have no transport field. TCP flags imply TCP.
    return "TCP" if packet.tcp_flags is not None else "IP"


def _flags(packet: PacketRecord) -> int:
    return packet.tcp_flags or 0


def _is_pure_syn(packet: PacketRecord) -> bool:
    return bool(_flags(packet) & _SYN) and not _flags(packet) & _ACK


def build_flows(packets: Sequence[PacketRecord]) -> list[Flow]:
    """Group packets into flows, in the order each flow started."""
    ordered = sorted(packets, key=lambda p: (p.timestamp, p.frame_number))
    open_flows: dict[tuple, list[PacketRecord]] = {}
    closed: dict[tuple, bool] = {}
    groups: list[list[PacketRecord]] = []
    for packet in ordered:
        ends = _endpoints(packet)
        if ends is None:
            continue
        key = (_transport(packet), frozenset(ends))
        group = open_flows.get(key)
        if group is None or (_is_pure_syn(packet) and closed.get(key)):
            group = []
            open_flows[key] = group
            closed[key] = False
            groups.append(group)
        group.append(packet)
        if _flags(packet) & (_FIN | _RST):
            closed[key] = True
    return [_make_flow(index, group) for index, group in enumerate(groups, start=1)]


def _make_flow(flow_id: int, group: list[PacketRecord]) -> Flow:
    client, server, rule = _client_and_server(group)
    return Flow(
        flow_id=flow_id,
        transport=_transport(group[0]),
        client_ip=client[0],
        client_port=client[1],
        server_ip=server[0],
        server_port=server[1],
        client_rule=rule,
        packets=tuple(group),
    )


def _client_and_server(group: list[PacketRecord]) -> tuple[tuple[str, int], tuple[str, int], str]:
    first_src, first_dst = _endpoints(group[0])  # type: ignore[misc]
    for packet in group:
        src, dst = _endpoints(packet)  # type: ignore[misc]
        if _is_pure_syn(packet):
            return src, dst, "SYN"
        if _flags(packet) & _SYN and _flags(packet) & _ACK:
            return dst, src, "SYN-ACK"
    a, b = first_src, first_dst
    if (a[1] < 1024) != (b[1] < 1024):
        return (b, a, "well-known port") if a[1] < 1024 else (a, b, "well-known port")
    if a[1] != b[1]:
        return (a, b, "ephemeral port") if a[1] > b[1] else (b, a, "ephemeral port")
    return a, b, "first packet"


# --------------------------------------------------------------- features --
@dataclass(frozen=True)
class FlowFeatures:
    """Features of one flow, computed over its first `window` packets."""

    window: int
    real_packets: int
    sizes: tuple[int, ...]
    directions: tuple[int, ...]
    iats: tuple[float, ...]
    packets_c2s: int
    packets_s2c: int
    bytes_c2s: int
    bytes_s2c: int
    duration_seconds: float
    # Extra features (task 2, section 13)
    direction_changes: int = 0
    max_burst: int = 0
    mean_burst: float = 0.0
    bytes_ratio_s2c_c2s: float | None = None
    iat_mean: float = 0.0
    iat_std: float = 0.0
    payload_packet_share: float = 0.0
    handshake_rtt_ms: float | None = None
    app_requests: int = 0
    app_responses: int = 0
    app_cache_hits: dict[str, int] = field(default_factory=dict)
    ended_by: str = "open"

    def as_row(self) -> dict[str, object]:
        """One flat row (for the table and the CSV export)."""
        row: dict[str, object] = {
            "real_packets": self.real_packets,
            "packets_c2s": self.packets_c2s,
            "packets_s2c": self.packets_s2c,
            "bytes_c2s": self.bytes_c2s,
            "bytes_s2c": self.bytes_s2c,
            "duration_s": round(self.duration_seconds, 6),
            "direction_changes": self.direction_changes,
            "max_burst": self.max_burst,
            "mean_burst": round(self.mean_burst, 3),
            "bytes_ratio_s2c_c2s": None if self.bytes_ratio_s2c_c2s is None else round(self.bytes_ratio_s2c_c2s, 3),
            "iat_mean_s": round(self.iat_mean, 6),
            "iat_std_s": round(self.iat_std, 6),
            "payload_packet_share": round(self.payload_packet_share, 3),
            "handshake_rtt_ms": None if self.handshake_rtt_ms is None else round(self.handshake_rtt_ms, 3),
            "app_requests": self.app_requests,
            "app_responses": self.app_responses,
            "app_server_cache_hits": self.app_cache_hits.get("server", 0),
            "app_proxy_cache_hits": self.app_cache_hits.get("proxy", 0),
            "ended_by": self.ended_by,
        }
        for index in range(self.window):
            row[f"size_{index + 1}"] = self.sizes[index]
            row[f"dir_{index + 1}"] = self.directions[index]
            row[f"iat_{index + 1}"] = round(self.iats[index], 6)
        return row


def packet_size(packet: PacketRecord) -> int:
    """IP total length; the frame length only when no IP length was decoded."""
    return packet.ip_length if packet.ip_length is not None else packet.length


def compute_features(flow: Flow, window: int = FEATURE_WINDOW) -> FlowFeatures:
    head = list(flow.packets[:window])
    real = len(head)
    pad = window - real
    sizes = [packet_size(p) for p in head]
    directions = [flow.direction(p) for p in head]
    iats = [0.0] + [head[i].timestamp - head[i - 1].timestamp for i in range(1, real)] if real else []

    c2s = [s for s, d in zip(sizes, directions) if d == 1]
    s2c = [s for s, d in zip(sizes, directions) if d == -1]
    bursts = _bursts(directions)
    gaps = iats[1:]
    with_payload = sum(1 for p in head if (p.payload_length or 0) > 0)
    requests, responses, cache_hits = _application_messages(flow, head)

    return FlowFeatures(
        window=window,
        real_packets=real,
        sizes=tuple(sizes + [0] * pad),
        directions=tuple(directions + [0] * pad),
        iats=tuple(iats + [0.0] * pad),
        packets_c2s=len(c2s),
        packets_s2c=len(s2c),
        bytes_c2s=sum(c2s),
        bytes_s2c=sum(s2c),
        duration_seconds=(head[-1].timestamp - head[0].timestamp) if real else 0.0,
        direction_changes=sum(1 for i in range(1, real) if directions[i] != directions[i - 1]),
        max_burst=max(bursts, default=0),
        mean_burst=statistics.fmean(bursts) if bursts else 0.0,
        bytes_ratio_s2c_c2s=(sum(s2c) / sum(c2s)) if sum(c2s) else None,
        iat_mean=statistics.fmean(gaps) if gaps else 0.0,
        iat_std=statistics.pstdev(gaps) if len(gaps) > 1 else 0.0,
        payload_packet_share=(with_payload / real) if real else 0.0,
        handshake_rtt_ms=_handshake_rtt_ms(head),
        app_requests=requests,
        app_responses=responses,
        app_cache_hits=cache_hits,
        ended_by=_ended_by(flow),
    )


def _ended_by(flow: Flow) -> str:
    """How the whole flow ended: "RST" (refused or aborted), "FIN" (orderly), or "open"."""
    flags = [_flags(p) for p in flow.packets]
    if any(f & _RST for f in flags):
        return "RST"
    if any(f & _FIN for f in flags):
        return "FIN"
    return "open"


def _bursts(directions: list[int]) -> list[int]:
    """Lengths of runs of consecutive packets in the same direction."""
    runs: list[int] = []
    for index, direction in enumerate(directions):
        if index and direction == directions[index - 1]:
            runs[-1] += 1
        else:
            runs.append(1)
    return runs


def _handshake_rtt_ms(head: list[PacketRecord]) -> float | None:
    """Time from the SYN to the SYN-ACK: the network round trip, before any app work."""
    syn = next((p for p in head if _is_pure_syn(p)), None)
    if syn is None:
        return None
    syn_ack = next((p for p in head if _flags(p) & _SYN and _flags(p) & _ACK and p.timestamp >= syn.timestamp), None)
    return None if syn_ack is None else (syn_ack.timestamp - syn.timestamp) * 1000


def _application_messages(flow: Flow, head: list[PacketRecord]) -> tuple[int, int, dict[str, int]]:
    """Count newline-delimited JSON requests / responses in the visible payload.

    Only meaningful for unencrypted traffic such as our EX2 protocol. Bytes
    of each direction are joined first, so a message split over two TCP
    segments is still counted once. TLS payload simply yields 0.
    """
    streams = {1: "", -1: ""}
    for packet in head:
        if packet.payload_text:
            streams[flow.direction(packet)] += packet.payload_text
    requests = responses = 0
    cache_hits: dict[str, int] = {}
    for direction, text in streams.items():
        for line in text.split("\n"):
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if not isinstance(message, dict):
                continue
            if direction == 1 and "mode" in message:
                requests += 1
            elif direction == -1 and "ok" in message:
                responses += 1
                layer = (message.get("meta") or {}).get("cache_layer")
                if isinstance(layer, str):
                    cache_hits[layer] = cache_hits.get(layer, 0) + 1
    return requests, responses, cache_hits


# --------------------------------------------------------------- analyzer --
# What each extra feature describes and why it may help classify traffic
# later (shown on the screen next to the values).
FEATURE_HELP: dict[str, str] = {
    "direction_changes": "How often the sender flips. Request/response chat flips a lot; a download hardly flips.",
    "max_burst": "Longest run of packets in one direction. Bulk transfer gives long bursts, chat gives short ones.",
    "mean_burst": "Average run length in one direction; a steadier view than the maximum.",
    "bytes_ratio_s2c_c2s": "Server bytes divided by client bytes: >1 download-like, <1 upload-like, ~1 balanced.",
    "iat_mean_s": "Mean gap between packets: a person typing is slow and irregular, a script is fast.",
    "iat_std_s": "Spread of the gaps: steady streams have a small spread, interactive use a large one.",
    "payload_packet_share": "Share of packets that carry data; the rest are bare ACK/SYN/FIN control packets.",
    "handshake_rtt_ms": "SYN to SYN-ACK time: network distance (microseconds on loopback, ms on the Internet).",
    "app_requests": "JSON requests seen in clear text (our protocol): many on one flow = a persistent connection.",
    "app_responses": "JSON responses seen in clear text; fewer than requests means an answer never came.",
    "app_server_cache_hits": "Responses marked cache_layer=server in the payload.",
    "app_proxy_cache_hits": "Responses marked cache_layer=proxy: the proxy answered without the server.",
    "ended_by": "FIN = orderly close, RST = refused or aborted (e.g. the server was down), open = still running.",
}


class FlowAnalyzer(AnalyzerBase):
    feature_window = FEATURE_WINDOW
    feature_help = FEATURE_HELP

    def features(self, flow: Flow, window: int = FEATURE_WINDOW) -> FlowFeatures:
        """Features of one flow (the UI calls this through the registry)."""
        return compute_features(flow, window)

    @property
    def name(self) -> str:
        return "flow"

    def analyze(self, packets: Sequence[PacketRecord]) -> AnalysisResult:
        flows = build_flows(packets)
        if not flows:
            return AnalysisResult(
                analyzer_name=self.name,
                summary="No TCP or UDP flows: no packet had both addresses and ports.",
            )
        evidence = tuple(
            Evidence(flow.packets[0].frame_number, f"flow {flow.label} starts here")
            for flow in flows
            if flow.packets[0].frame_number >= 1
        )
        tcp = sum(1 for flow in flows if flow.transport == "TCP")
        return AnalysisResult(
            analyzer_name=self.name,
            summary=f"{len(flows)} flows ({tcp} TCP, {len(flows) - tcp} other).",
            evidence=evidence,
            confidence=1.0,
            flows=tuple(flows),
        )

    def get_visualizations(self, result: AnalysisResult) -> list[VisualizationSpec]:
        if not result.flows:
            return []
        return [
            VisualizationSpec(
                title="Packets per flow",
                kind="flow_packets",
                data=tuple((f"#{flow.flow_id}", flow.packet_count) for flow in result.flows),
            )
        ]
