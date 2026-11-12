"""Capture overview screen.

This module must not import pyshark. It only displays dataclasses returned
by `PcapLoader`. Analyzer plugins are discovered elsewhere and are not
rendered here; this screen is upload/select plus basic stats.
"""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

# `streamlit run src/ui/app.py` puts src/ui on sys.path, not the repo root,
# so `import src` would fail without this insertion.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import streamlit as st
from dotenv import load_dotenv

from src.core.models import CaptureSummary
from src.core.pcap_loader import PcapFileNotFoundError, PcapLoadError, PcapLoader

_ALLOWED_SUFFIXES = {".pcap", ".pcapng", ".cap"}


def main() -> None:
    # Load .env from the repo even when Streamlit's working directory differs.
    load_dotenv(_REPO_ROOT / ".env")
    st.set_page_config(page_title="PCAP Dashboard", layout="centered")
    st.title("PCAP Dashboard")
    st.write(
        "Upload a capture or type a path. This screen shows capture stats only: "
        "packet count, time span, top endpoints, and top protocols."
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

    if not st.button("Load capture", type="primary"):
        return

    try:
        summary = load_selected_capture(uploaded, typed_path)
    except PcapLoadError as exc:
        st.error(str(exc))
        return

    render_summary(summary)


def load_selected_capture(uploaded: Any, typed_path: str) -> CaptureSummary:
    """Load whichever capture the user selected.

    An upload is written to a temp file because tshark reads a filesystem
    path. The temp file is removed as soon as the summary is built.
    """
    path, cleanup = resolve_capture_location(uploaded, typed_path)
    tshark_path = os.environ.get("TSHARK_PATH", "").strip() or None
    try:
        return PcapLoader(tshark_path=tshark_path).load_summary(path)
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
    """Show the loader's dataclasses. No charts beyond the packet count."""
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
