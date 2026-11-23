"""JSON context for a question. The capture file stays out of this dict."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from src.core.models import AnalysisResult, CaptureSummary, HTTPTransaction


def build_context(
    summary: CaptureSummary,
    transactions: Sequence[HTTPTransaction],
    analysis: AnalysisResult,
) -> dict[str, Any]:
    """Return a JSON-ready dict the answerer can read without the PCAP.

    The loader keeps the path and the bytes. These models do not carry
    either one, and this function does not add them, so a later API call
    cannot open the file even if it wanted to.
    """
    payload: dict[str, Any] = {
        "capture": {
            "packet_count": summary.packet_count,
            "start_time": summary.start_time,
            "end_time": summary.end_time,
            "duration_seconds": summary.duration_seconds,
            "top_endpoints": [
                {"ip": item.ip, "packets": item.packets} for item in summary.top_endpoints
            ],
            "top_protocols": [
                {"protocol": item.protocol, "packets": item.packets}
                for item in summary.top_protocols
            ],
        },
        "transactions": [_transaction(tx) for tx in transactions],
        "analysis": {
            "analyzer_name": analysis.analyzer_name,
            "summary": analysis.summary,
            "confidence": analysis.confidence,
            "evidence": [
                {"frame_number": item.frame_number, "detail": item.detail}
                for item in analysis.evidence
            ],
        },
    }
    # Round-trip so a Path or a byte string fails here, before a client sees it.
    encoded = json.dumps(payload)
    decoded: dict[str, Any] = json.loads(encoded)
    return decoded


def _transaction(tx: HTTPTransaction) -> dict[str, Any]:
    return {
        "method": tx.method,
        "host": tx.host,
        "uri": tx.uri,
        "src_ip": tx.src_ip,
        "dst_ip": tx.dst_ip,
        "src_port": tx.src_port,
        "dst_port": tx.dst_port,
        "status_code": tx.status_code,
        "response_time_ms": tx.response_time_ms,
        "request_frame": tx.request_frame,
        "response_frame": tx.response_frame,
        "confidence": tx.confidence,
    }
