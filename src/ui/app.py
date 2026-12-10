"""Capture overview: stats, HTTP transactions, one chart, and a question box.

This module must not import pyshark. It only displays dataclasses returned
by `PcapLoader` and the HTTP analyzer registered under the name "http".
Questions are answered from those dataclasses. The capture file is not sent.
"""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

# `streamlit run src/ui/app.py` puts src/ui on sys.path, not the repo root,
# so `import src` would fail without this insertion.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

from src.ai.context_builder import build_context
from src.ai.qa_service import Answer, answer_question, answer_with_api
from src.core.models import (
    AnalysisResult,
    CaptureSummary,
    Evidence,
    HTTPTransaction,
    PacketRecord,
)
from src.core.pcap_loader import PcapFileNotFoundError, PcapLoadError, PcapLoader
from src.core.registry import discover_analyzers

_ALLOWED_SUFFIXES = {".pcap", ".pcapng", ".cap"}
# 4xx and 5xx are drawn in red. A normal response stays blue.
ERROR_BAR_COLOR = "#c0392b"
OK_BAR_COLOR = "#2c7fb8"


def main() -> None:
    # Load .env from the repo even when Streamlit's working directory differs.
    load_dotenv(_REPO_ROOT / ".env")
    st.set_page_config(page_title="PCAP Dashboard", layout="wide")
    st.title("PCAP Dashboard")
    st.write(
        "Upload a capture or type a path. After it loads you get the capture "
        "stats, the HTTP transactions, and one chart."
    )

    uploaded = st.file_uploader(
        "Upload a capture",
        type=["pcap", "pcapng", "cap"],
        help="The file is read on this machine with tshark. It is not uploaded to a server.",
    )
    typed_path = st.text_input(
        "Or select a capture by path",
        placeholder="/path/to/capture.pcapng",
    )
    if uploaded is not None and typed_path.strip():
        st.caption("Both an upload and a path are set. The upload is used.")

    if st.button("Load capture", type="primary"):
        try:
            summary, packets = load_selected_view(uploaded, typed_path)
        except PcapLoadError as exc:
            st.error(str(exc))
        else:
            # The select box reruns the script, so the loaded capture has to
            # survive that rerun. Otherwise the table would disappear.
            st.session_state["capture_summary"] = summary
            st.session_state["capture_packets"] = packets
            # The previous answer cited frames from the previous file.
            st.session_state.pop("qa_result", None)

    summary = st.session_state.get("capture_summary")
    packets = st.session_state.get("capture_packets")
    if summary is None or packets is None:
        return

    render_summary(summary)
    render_http_view(summary, packets)
    render_flow_view(packets)


def load_selected_capture(uploaded: Any, typed_path: str) -> CaptureSummary:
    """Load whichever capture the user selected.

    An upload is written to a temp file because tshark reads a filesystem
    path. The temp file is removed as soon as the summary is built.
    """
    path, cleanup = resolve_capture_location(uploaded, typed_path)
    try:
        return _loader().load_summary(path)
    finally:
        cleanup()


def load_selected_view(
    uploaded: Any, typed_path: str
) -> tuple[CaptureSummary, tuple[PacketRecord, ...]]:
    """Same file rules as `load_selected_capture`, plus every packet.

    The HTTP table needs the packets. Reading them in the same call as the
    summary avoids a second tshark pass.
    """
    path, cleanup = resolve_capture_location(uploaded, typed_path)
    try:
        return _loader().load_capture(path)
    finally:
        cleanup()


def resolve_capture_location(
    uploaded: Any, typed_path: str
) -> tuple[Path, Callable[[], None]]:
    """Return a path plus a cleanup callback.

    The upload wins when both inputs are set so a stale path cannot override
    the file the user just chose. Cleanup is a no-op for a typed path.
    """
    if uploaded is not None:
        name = str(getattr(uploaded, "name", "capture.pcap"))
        payload = uploaded.getvalue()
        if not isinstance(payload, (bytes, bytearray)):
            payload = bytes(payload)
        path = _write_temp_capture(name, bytes(payload))
        return path, lambda: _remove_quiet(path)

    text = typed_path.strip()
    if not text:
        raise PcapFileNotFoundError(
            "PCAP file not found: choose an upload or enter a path to an existing capture."
        )
    return Path(text).expanduser(), lambda: None


def render_summary(summary: CaptureSummary) -> None:
    """Show the loader's overview numbers."""
    count_column, duration_column = st.columns(2)
    count_column.metric("Packets", summary.packet_count)
    duration_column.metric("Duration (seconds)", f"{summary.duration_seconds:.3f}")
    st.write(f"Start (local time): {_format_timestamp(summary.start_time)}")
    st.write(f"End (local time): {_format_timestamp(summary.end_time)}")

    st.subheader("Top endpoints")
    if summary.top_endpoints:
        st.table(
            [{"IP": item.ip, "Packets": item.packets} for item in summary.top_endpoints]
        )
    else:
        st.write("No IP endpoints in this capture.")

    st.subheader("Top protocols")
    st.table(
        [
            {"Protocol": item.protocol, "Packets": item.packets}
            for item in summary.top_protocols
        ]
    )


def render_http_view(summary: CaptureSummary, packets: Sequence[PacketRecord]) -> None:
    """Transactions from the registered HTTP analyzer, then one chart."""
    # The screen asks the registry by name so it does not construct classes.
    result = discover_analyzers().get("http").analyze(packets)
    caption, figure = choose_chart(summary, result.transactions)
    st.subheader("Chart")
    st.caption(caption)
    st.plotly_chart(figure)

    st.subheader("HTTP transactions")
    st.write(result.summary)
    selected: int | None = None
    if not result.transactions:
        st.write("No HTTP transactions to select.")
    else:
        st.dataframe(transaction_frame(result.transactions), hide_index=True)
        labels = [transaction_label(tx) for tx in result.transactions]
        selected = st.selectbox(
            "Select a transaction",
            options=list(range(len(result.transactions))),
            format_func=lambda index: labels[index],
        )
        render_transaction_detail(result.transactions[selected], result.evidence)
    render_question(summary, result, selected)


def render_flow_view(packets: Sequence[PacketRecord]) -> None:
    """V2 (task 2): pick a flow, see who is client and server, and its features."""
    analyzer = discover_analyzers().get("flow")
    result = analyzer.analyze(packets)
    window = analyzer.feature_window
    st.header("Flows (V2)")
    st.caption(
        "A flow is TCP or UDP plus the two IP:port endpoints, in either order. "
        "The client is the side that sent the SYN; without a handshake, the side "
        "with the higher (ephemeral) port. Direction: +1 client to server, -1 "
        f"server to client. Features use the first {window} packets; size is the IP "
        "total length and includes packets without payload (ACK). Fewer packets "
        "are padded with size 0, direction 0, IAT 0."
    )
    st.write(result.summary)
    if not result.flows:
        return

    st.dataframe(flow_frame(result.flows), hide_index=True)
    flow = st.selectbox(
        "Select a flow",
        options=list(result.flows),
        format_func=lambda item: item.label,
    )
    features = analyzer.features(flow)

    client_column, server_column = st.columns(2)
    client_column.metric("Client (source)", f"{flow.client_ip}:{flow.client_port}")
    server_column.metric("Server (destination)", f"{flow.server_ip}:{flow.server_port}")
    st.write(
        f"Transport: {flow.transport}. Client decided by: {flow.client_rule}. "
        f"Start: {_format_timestamp(flow.start_time)}. End: {_format_timestamp(flow.end_time)}. "
        f"Packets: {flow.packet_count}. Duration: {flow.duration_seconds:.6f} s."
    )

    st.subheader(f"First {window} packets")
    st.caption(f"{features.real_packets} real packets, {window - features.real_packets} padding rows.")
    st.plotly_chart(packet_sequence_figure(features))
    st.dataframe(packet_window_frame(flow, features), hide_index=True)

    st.subheader("Basic features")
    st.table(
        [
            {"Feature": "Packets client to server", "Value": str(features.packets_c2s)},
            {"Feature": "Packets server to client", "Value": str(features.packets_s2c)},
            {"Feature": "Bytes client to server", "Value": str(features.bytes_c2s)},
            {"Feature": "Bytes server to client", "Value": str(features.bytes_s2c)},
            {"Feature": "Duration of the window (s)", "Value": f"{features.duration_seconds:.6f}"},
        ]
    )
    st.subheader("Extra features")
    row = features.as_row()
    st.table(
        [
            {"Feature": name, "Value": _blank(row[name]), "What it tells": text}
            for name, text in analyzer.feature_help.items()
        ]
    )
    all_rows = [
        {"flow_id": item.flow_id, "transport": item.transport,
         "client": f"{item.client_ip}:{item.client_port}",
         "server": f"{item.server_ip}:{item.server_port}",
         **analyzer.features(item).as_row()}
        for item in result.flows
    ]
    st.download_button(
        "Download features of all flows (CSV)",
        data=pd.DataFrame(all_rows).to_csv(index=False).encode("utf-8"),
        file_name="flow_features.csv",
        mime="text/csv",
    )


def flow_frame(flows: Sequence[Any]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Flow": flow.flow_id,
                "Transport": flow.transport,
                "Client": f"{flow.client_ip}:{flow.client_port}",
                "Server": f"{flow.server_ip}:{flow.server_port}",
                "Start": _format_timestamp(flow.start_time),
                "End": _format_timestamp(flow.end_time),
                "Packets": flow.packet_count,
                "Client by": flow.client_rule,
            }
            for flow in flows
        ]
    )


def packet_window_frame(flow: Any, features: Any) -> pd.DataFrame:
    rows = []
    for index in range(features.window):
        packet = flow.packets[index] if index < features.real_packets else None
        rows.append(
            {
                "#": index + 1,
                "Frame": packet.frame_number if packet else None,
                "Size (IP bytes)": features.sizes[index],
                "Direction": features.directions[index],
                "IAT (ms)": round(features.iats[index] * 1000, 3),
                "Payload bytes": (packet.payload_length or 0) if packet else None,
            }
        )
    return pd.DataFrame(rows)


def packet_sequence_figure(features: Any) -> go.Figure:
    """Size times direction: bars up are client to server, bars down server to client."""
    signed = [size * direction for size, direction in zip(features.sizes, features.directions)]
    colors = [OK_BAR_COLOR if value >= 0 else "#e6550d" for value in signed]
    figure = go.Figure(go.Bar(x=list(range(1, features.window + 1)), y=signed, marker_color=colors))
    figure.update_layout(
        title="Packet size by direction (up: client to server, down: server to client)",
        xaxis_title="Packet number in the flow",
        yaxis_title="IP bytes × direction",
        height=320,
    )
    return figure


def choose_chart(
    summary: CaptureSummary, transactions: Sequence[HTTPTransaction]
) -> tuple[str, go.Figure]:
    """Pick the one chart for this capture.

    Response time is useful once a response was matched. With no HTTP
    timings the protocol mix is the fallback, so the screen still has a figure.
    """
    timed = [tx for tx in transactions if tx.response_time_ms is not None]
    if timed:
        return (
            "Each bar is one matched HTTP transaction. Red means status 400 or higher.",
            response_time_figure(timed),
        )
    if transactions:
        caption = (
            "HTTP requests have no matched response, so there is no response time "
            "to plot. The chart shows the protocol mix instead."
        )
    else:
        caption = "No HTTP in this capture, so the chart shows the protocol mix."
    return caption, protocol_mix_figure(summary)


def response_time_figure(transactions: Sequence[HTTPTransaction]) -> go.Figure:
    colors = [
        ERROR_BAR_COLOR if is_http_error(tx.status_code) else OK_BAR_COLOR
        for tx in transactions
    ]
    figure = go.Figure(
        data=[
            go.Bar(
                x=[transaction_label(tx) for tx in transactions],
                y=[tx.response_time_ms for tx in transactions],
                marker_color=colors,
            )
        ]
    )
    figure.update_layout(
        title="HTTP response time",
        yaxis_title="Response time (ms)",
        xaxis_title="Transaction",
    )
    return figure


def protocol_mix_figure(summary: CaptureSummary) -> go.Figure:
    figure = go.Figure(
        data=[
            go.Pie(
                labels=[item.protocol for item in summary.top_protocols],
                values=[item.packets for item in summary.top_protocols],
            )
        ]
    )
    figure.update_layout(title="Protocol mix")
    return figure


def transaction_frame(transactions: Sequence[HTTPTransaction]) -> pd.DataFrame:
    rows = []
    for tx in transactions:
        rows.append(
            {
                "Method": _blank(tx.method),
                "Host": _blank(tx.host),
                "URI": _blank(tx.uri),
                "Client IP": _blank(tx.src_ip),
                "Client port": _blank(tx.src_port),
                "Server IP": _blank(tx.dst_ip),
                "Server port": _blank(tx.dst_port),
                "Status": _blank(tx.status_code),
                "Response ms": "" if tx.response_time_ms is None else f"{tx.response_time_ms:.3f}",
                "Req frame": _blank(tx.request_frame),
                "Resp frame": _blank(tx.response_frame),
                "Flag": flag_text(tx),
            }
        )
    return pd.DataFrame(rows)


def render_transaction_detail(tx: HTTPTransaction, evidence: Sequence[Evidence]) -> None:
    st.subheader("Transaction details")
    if is_http_error(tx.status_code):
        st.error(f"HTTP status {tx.status_code} is an error (400 or higher).")
    if tx.confidence < 1:
        st.warning(
            f"Uncertain match, confidence {tx.confidence:.2f}. "
            "No later response reversed this request's 4-tuple."
        )
    rows = [
        ("Method", tx.method),
        ("Host", tx.host),
        ("URI", tx.uri),
        ("Client IP", tx.src_ip),
        ("Client port", tx.src_port),
        ("Server IP", tx.dst_ip),
        ("Server port", tx.dst_port),
        ("Status", tx.status_code),
        ("Response time (ms)", None if tx.response_time_ms is None else f"{tx.response_time_ms:.3f}"),
        ("Request frame", tx.request_frame),
        ("Response frame", tx.response_frame),
        ("Confidence", tx.confidence),
    ]
    st.table([{"Field": name, "Value": _blank(value)} for name, value in rows])
    frames = {tx.request_frame, tx.response_frame}
    related = [item for item in evidence if item.frame_number in frames]
    if related:
        st.write("Evidence")
        st.table(
            [{"Frame": item.frame_number, "Detail": item.detail} for item in related]
        )


def render_question(
    summary: CaptureSummary,
    result: AnalysisResult,
    selected_index: int | None,
) -> None:
    """Ask about the transactions already on screen.

    The box stays on the local stub unless the user opts in. A key sitting
    in the environment must not turn Ask into a network call.
    """
    st.subheader("Question")
    st.caption(
        "The answer uses the transactions on this page. The capture file is not included."
    )
    question = st.text_input(
        "Ask about this capture",
        placeholder="Which request was the slowest?",
        key="qa_question",
    )
    use_api = st.checkbox("Use the API", value=False, key="qa_use_api")
    if st.button("Ask"):
        context = build_context(summary, result.transactions, result)
        selected_frame = _selected_request_frame(result.transactions, selected_index)
        if use_api and os.environ.get("OPENAI_API_KEY", "").strip():
            answer = answer_with_api(
                question,
                context,
                selected_request_frame=selected_frame,
            )
        else:
            if use_api:
                st.info("OPENAI_API_KEY is not set, so this answer is local.")
            answer = answer_question(
                question,
                context,
                selected_request_frame=selected_frame,
            )
        st.session_state["qa_result"] = answer

    stored = st.session_state.get("qa_result")
    if isinstance(stored, Answer):
        show_answer(stored)


def show_answer(answer: Answer) -> None:
    frames = ", ".join(str(frame) for frame in answer.evidence_frames)
    st.table(
        [
            {"Field": "Answer", "Value": answer.text},
            {"Field": "Evidence frames", "Value": frames or "none"},
            {"Field": "Confidence", "Value": f"{answer.confidence:.2f}"},
        ]
    )


def _selected_request_frame(
    transactions: Sequence[HTTPTransaction],
    selected_index: int | None,
) -> int | None:
    if selected_index is None:
        return None
    if selected_index < 0 or selected_index >= len(transactions):
        return None
    return transactions[selected_index].request_frame


def transaction_label(tx: HTTPTransaction) -> str:
    status = str(tx.status_code) if tx.status_code is not None else "no response"
    target = tx.uri or tx.host or "HTTP"
    return f"frame {tx.request_frame}: {tx.method or '?'} {target} -> {status}"


def flag_text(tx: HTTPTransaction) -> str:
    flags: list[str] = []
    if is_http_error(tx.status_code):
        flags.append("HTTP error")
    if tx.confidence < 1:
        flags.append("uncertain match")
    return ", ".join(flags)


def is_http_error(status_code: int | None) -> bool:
    # 4xx and 5xx are client and server errors. Redirects (3xx) stay unmarked.
    return status_code is not None and status_code >= 400


def _loader() -> PcapLoader:
    tshark_path = os.environ.get("TSHARK_PATH", "").strip() or None
    return PcapLoader(tshark_path=tshark_path)


def _blank(value: object) -> str:
    if value is None:
        return ""
    return str(value)


def _format_timestamp(epoch_seconds: float) -> str:
    # Local time matches Wireshark's default column, which is what students
    # compare against when they check the dashboard by hand.
    return datetime.fromtimestamp(epoch_seconds).strftime("%Y-%m-%d %H:%M:%S")


def _write_temp_capture(name: str, payload: bytes) -> Path:
    suffix = Path(name).suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        suffix = ".pcap"
    handle = tempfile.NamedTemporaryFile(
        prefix="pcap-dashboard-",
        suffix=suffix,
        delete=False,
    )
    try:
        handle.write(payload)
    finally:
        handle.close()
    return Path(handle.name)


def _remove_quiet(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return


if __name__ == "__main__":
    main()
