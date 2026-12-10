"""V2 flow analyzer: flow identity, client/server, the 30-packet features."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from src.analyzers.flow_analyzer import FlowAnalyzer, build_flows, compute_features
from src.core.models import PacketRecord

SYN, SYN_ACK, ACK, PSH_ACK, FIN_ACK, RST = 0x02, 0x12, 0x10, 0x18, 0x11, 0x04
C, S = ("10.0.0.1", 50000), ("10.0.0.2", 5555)
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def tcp(frame, t, src, dst, flags, ip_len=52, payload=None):
    text = None if payload is None else payload
    return PacketRecord(
        frame_number=frame, timestamp=t, length=ip_len + 14,
        src_ip=src[0], src_port=src[1], dst_ip=dst[0], dst_port=dst[1],
        protocol="TCP", transport="TCP", ip_length=ip_len,
        payload_length=len(text.encode()) if text else 0, tcp_flags=flags, payload_text=text,
    )


def handshake_and_one_exchange(start=0.0, client=C):
    req = json.dumps({"id": 1, "mode": "calc", "data": {"expr": "1+1"}}) + "\n"
    resp = json.dumps({"ok": True, "result": 2.0, "meta": {"cache_layer": None}}) + "\n"
    return [
        tcp(1, start + 0.000, client, S, SYN, 60),
        tcp(2, start + 0.001, S, client, SYN_ACK, 60),
        tcp(3, start + 0.002, client, S, ACK),
        tcp(4, start + 0.100, client, S, PSH_ACK, 52 + len(req), req),
        tcp(5, start + 0.101, S, client, ACK),
        tcp(6, start + 0.102, S, client, PSH_ACK, 52 + len(resp), resp),
        tcp(7, start + 0.200, client, S, FIN_ACK),
        tcp(8, start + 0.201, S, client, FIN_ACK),
    ]


def test_one_tcp_connection_is_one_flow_with_the_syn_sender_as_client():
    flows = build_flows(handshake_and_one_exchange())
    assert len(flows) == 1
    flow = flows[0]
    assert (flow.client_ip, flow.client_port) == C
    assert (flow.server_ip, flow.server_port) == S
    assert flow.client_rule == "SYN" and flow.packet_count == 8


def test_features_pad_to_30_and_count_each_direction():
    flow = build_flows(handshake_and_one_exchange())[0]
    f = compute_features(flow)
    assert f.real_packets == 8
    assert len(f.sizes) == len(f.directions) == len(f.iats) == 30
    assert f.directions[:8] == (1, -1, 1, 1, -1, -1, 1, -1) and set(f.directions[8:]) == {0}
    assert f.sizes[0] == 60 and set(f.sizes[8:]) == {0}
    assert f.iats[0] == 0.0 and f.iats[3] == pytest.approx(0.098)
    assert (f.packets_c2s, f.packets_s2c) == (4, 4)
    assert f.bytes_c2s == sum(s for s, d in zip(f.sizes, f.directions) if d == 1)
    assert f.duration_seconds == pytest.approx(0.201)


def test_extra_features():
    f = compute_features(build_flows(handshake_and_one_exchange())[0])
    assert f.direction_changes == 5          # + - + + - - + -
    assert f.max_burst == 2
    assert f.handshake_rtt_ms == pytest.approx(1.0)
    assert f.app_requests == 1 and f.app_responses == 1
    assert f.payload_packet_share == pytest.approx(2 / 8)
    assert f.ended_by == "FIN"


def test_a_new_syn_after_fin_on_the_same_ports_is_a_new_flow():
    first = handshake_and_one_exchange(0.0)
    second = [
        PacketRecord(**{**p.__dict__, "frame_number": p.frame_number + 8})
        for p in handshake_and_one_exchange(5.0)
    ]
    flows = build_flows(first + second)
    assert [flow.packet_count for flow in flows] == [8, 8]


def test_reply_direction_does_not_create_a_second_flow():
    packets = handshake_and_one_exchange()
    assert len(build_flows(list(reversed(packets)))) == 1  # order fixed by timestamp


def test_udp_without_handshake_uses_the_ephemeral_port_as_client():
    packets = [
        PacketRecord(1, 0.0, 70, "10.0.0.5", "10.0.0.9", 5353, 61000, "DNS", transport="UDP", ip_length=56),
        PacketRecord(2, 0.1, 90, "10.0.0.9", "10.0.0.5", 61000, 5353, "DNS", transport="UDP", ip_length=76),
    ]
    flow = build_flows(packets)[0]
    assert (flow.client_ip, flow.client_port) == ("10.0.0.9", 61000)
    assert flow.client_rule == "ephemeral port"
    assert compute_features(flow).directions[:2] == (-1, 1)


def test_well_known_port_is_the_server():
    packets = [PacketRecord(1, 0.0, 60, "10.0.0.2", "10.0.0.1", 443, 50000, "TLS", transport="TCP", ip_length=46)]
    flow = build_flows(packets)[0]
    assert flow.server_port == 443 and flow.client_rule == "well-known port"


def test_packets_without_ports_are_not_flows():
    result = FlowAnalyzer().analyze([PacketRecord(1, 0.0, 42, protocol="ARP")])
    assert result.flows == () and "No TCP or UDP flows" in result.summary


def test_a_message_split_over_two_segments_is_counted_once():
    req = json.dumps({"mode": "calc", "data": {"expr": "2*2"}}) + "\n"
    half = len(req) // 2
    packets = [
        tcp(1, 0.0, C, S, SYN, 60),
        tcp(2, 0.1, C, S, PSH_ACK, 52 + half, req[:half]),
        tcp(3, 0.2, C, S, PSH_ACK, 52 + len(req) - half, req[half:]),
    ]
    assert compute_features(build_flows(packets)[0]).app_requests == 1


def test_records_without_ip_length_fall_back_to_the_frame_length():
    packets = [PacketRecord(1, 0.0, 99, "1.1.1.1", "2.2.2.2", 40000, 80, "TCP", tcp_flags=SYN)]
    assert compute_features(build_flows(packets)[0]).sizes[0] == 99


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")
def test_real_capture_proxy_scenario_shows_two_flows_and_a_proxy_hit():
    from src.core.pcap_loader import PcapLoader

    _, packets = PcapLoader().load_capture(FIXTURES / "scenario2_with_proxy.pcapng")
    flows = build_flows(packets)
    assert [flow.server_port for flow in flows] == [5554, 5555]
    client_side, server_side = (compute_features(flow) for flow in flows)
    assert client_side.app_requests == 3 and client_side.app_cache_hits.get("proxy") == 1
    assert server_side.app_requests == 2  # the repeated request never reached the server


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")
def test_real_capture_server_down_ends_with_a_reset():
    from src.core.pcap_loader import PcapLoader

    _, packets = PcapLoader().load_capture(FIXTURES / "scenario3_server_down.pcapng")
    endings = [compute_features(flow).ended_by for flow in build_flows(packets)]
    assert endings[-1] == "RST"
