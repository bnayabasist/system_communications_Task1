"""Read a capture with pyshark and return dataclasses.

This is the only module that may import pyshark. The import stays inside
the functions that open a capture so the UI can import the error types
without loading tshark.
"""

from __future__ import annotations

import asyncio
import os
import warnings
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from src.core.models import (
    CaptureSummary,
    EndpointCount,
    PacketRecord,
    ProtocolCount,
)

_TSHARK_INSTALL_HINT = (
    "tshark is not installed or not on PATH. Install Wireshark, add the "
    "tshark executable to PATH, or set TSHARK_PATH to the full path of the "
    "tshark executable. See the README."
)


class PcapLoadError(Exception):
    """Base error for capture problems the UI can show as text."""


class PcapFileNotFoundError(PcapLoadError):
    """The path is missing or is not a file. Checked before tshark runs."""


class EmptyCaptureError(PcapLoadError):
    """The file exists but contains no packets."""


class TsharkNotInstalledError(PcapLoadError):
    """The tshark binary (or the pyshark package that launches it) is missing."""


class PcapLoader:
    """Build a `CaptureSummary` and the packet list from a PCAP or PCAPNG path.

    `tshark_path` is an optional executable path or a directory that
    contains the executable. Leave it empty to search PATH.
    """

    def __init__(self, tshark_path: str | None = None) -> None:
        self._tshark_path = tshark_path

    def load_summary(self, capture_path: str | Path, *, top_n: int = 10) -> CaptureSummary:
        """Return packet count, time span, top endpoints, and top protocols.

        Missing files and empty files fail before tshark is started so those
        cases stay easy to test on a machine without Wireshark.
        """
        summary, _packets = self.load_capture(capture_path, top_n=top_n)
        return summary

    def load_capture(
        self, capture_path: str | Path, *, top_n: int = 10
    ) -> tuple[CaptureSummary, tuple[PacketRecord, ...]]:
        """Read the file once and return the overview plus every packet.

        The screen shows both the stats and the HTTP table. A second tshark
        pass would be slower and could disagree if the file changed.
        """
        if top_n < 1:
            raise ValueError("top_n must be at least 1")

        path = Path(capture_path).expanduser()
        if not path.is_file():
            raise PcapFileNotFoundError(
                f"PCAP file not found: {path}. Upload a capture or choose an existing path."
            )
        if path.stat().st_size == 0:
            raise EmptyCaptureError(
                f"Capture is empty: {path} is 0 bytes and has no packets."
            )

        resolved_tshark = resolve_tshark_executable(self._tshark_path)
        records = self._read_packet_records(path, resolved_tshark)
        if not records:
            raise EmptyCaptureError(
                f"Capture is empty: {path} contains no packets."
            )
        return summarize_packets(records, top_n=top_n), tuple(records)

    def _read_packet_records(self, capture_path: Path, tshark_executable: str) -> list[PacketRecord]:
        """Dissect the file. pyshark is imported here, not at module import."""
        try:
            import pyshark
        except ImportError as exc:
            raise TsharkNotInstalledError(
                "Could not import pyshark, so tshark cannot be started. "
                + _TSHARK_INSTALL_HINT
            ) from exc

        # Python 3.12 does not create a default event loop. pyshark still
        # expects one, and without it a missing loop looks like a bad PCAP.
        records: list[PacketRecord] = []
        capture: Any = None
        try:
            capture = pyshark.FileCapture(
                str(capture_path),
                tshark_path=tshark_executable,
                keep_packets=False,
                eventloop=_event_loop_for_tshark(),
            )
            for packet in capture:
                records.append(packet_to_record(packet))
        except PcapLoadError:
            raise
        except Exception as exc:
            # pyshark raises OSError, TSharkCrashException, or RuntimeError
            # depending on the file. The UI should get one sentence.
            raise PcapLoadError(
                f"Could not read capture '{capture_path.name}' with tshark: {exc}"
            ) from exc
        finally:
            if capture is not None:
                _close_capture(capture)
        return records


def summarize_packets(packets: Sequence[PacketRecord], *, top_n: int = 10) -> CaptureSummary:
    """Summarize records that are already decoded.

    Times use min and max rather than the first and last packet because a
    merged capture is not always in order. Packet count is the number of
    records, not the highest frame number, because a display filter can
    leave gaps.
    """
    if top_n < 1:
        raise ValueError("top_n must be at least 1")
    if not packets:
        raise EmptyCaptureError("Capture is empty: no packets to summarize.")

    start_time = min(packet.timestamp for packet in packets)
    end_time = max(packet.timestamp for packet in packets)
    endpoints = _top_counts(
        (
            address
            for packet in packets
            for address in (packet.src_ip, packet.dst_ip)
            if address
        ),
        top_n,
    )
    # UNKNOWN keeps ARP and other non-decoded frames visible in the overview
    # instead of silently dropping them from the protocol list.
    protocols = _top_counts(
        ((packet.protocol or "UNKNOWN") for packet in packets),
        top_n,
    )
    return CaptureSummary(
        packet_count=len(packets),
        start_time=start_time,
        end_time=end_time,
        duration_seconds=end_time - start_time,
        top_endpoints=tuple(EndpointCount(ip, count) for ip, count in endpoints),
        top_protocols=tuple(
            ProtocolCount(protocol, count) for protocol, count in protocols
        ),
    )


def packet_to_record(packet: Any) -> PacketRecord:
    """Copy the few pyshark fields we keep into a `PacketRecord`.

    Layer access is defensive: a frame with no IP layer raises AttributeError
    on `packet.ip` inside pyshark, and that frame must still be counted.
    """
    src_ip = _layer_text(packet, ("ip", "ipv6"), "src")
    dst_ip = _layer_text(packet, ("ip", "ipv6"), "dst")
    src_port = _optional_int(_layer_text(packet, ("tcp", "udp"), "srcport"))
    dst_port = _optional_int(_layer_text(packet, ("tcp", "udp"), "dstport"))
    timestamp_text = _text(getattr(packet, "sniff_timestamp", None))
    method, host, uri, status_code, http_direction = _http_fields(packet)
    return PacketRecord(
        frame_number=_optional_int(getattr(packet, "number", None)) or 0,
        timestamp=float(timestamp_text) if timestamp_text is not None else 0.0,
        length=_optional_int(getattr(packet, "length", None)) or 0,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=_text(getattr(packet, "highest_layer", None)) or "UNKNOWN",
        method=method,
        host=host,
        uri=uri,
        status_code=status_code,
        http_direction=http_direction,
    )


def _http_fields(
    packet: Any,
) -> tuple[str | None, str | None, str | None, int | None, str | None]:
    """Copy the HTTP layer into plain values.

    The matcher never sees the pyshark packet. Direction is decided here so
    a later step can tell a request from a response without guessing from
    the port (443 is often TLS and has no HTTP fields at all).
    """
    method = _layer_text(packet, ("http",), "request_method")
    host = _layer_text(packet, ("http",), "host")
    uri = _layer_text(packet, ("http",), "request_uri")
    if uri is None:
        # Some tshark builds fill only the absolute form of the URI.
        uri = _layer_text(packet, ("http",), "request_full_uri")
    status_code = _optional_int(_layer_text(packet, ("http",), "response_code"))
    direction = _http_direction(
        method=method,
        status_code=status_code,
        request_flag=_layer_text(packet, ("http",), "request"),
        response_flag=_layer_text(packet, ("http",), "response"),
    )
    return method, host, uri, status_code, direction


def _http_direction(
    *,
    method: str | None,
    status_code: int | None,
    request_flag: str | None,
    response_flag: str | None,
) -> str | None:
    """Return "request", "response", or None.

    A method is a request line and a status code is a status line. The
    boolean flags only help when tshark marked the side but left the line
    blank. If both a method and a status are present, keep the request:
    dropping it would hide the transaction the response belongs to.
    """
    if method is not None:
        return "request"
    if status_code is not None:
        return "response"
    request_marked = _tshark_flag(request_flag)
    response_marked = _tshark_flag(response_flag)
    if request_marked and not response_marked:
        return "request"
    if response_marked and not request_marked:
        return "response"
    if request_marked:
        return "request"
    return None


def _tshark_flag(value: str | None) -> bool:
    # tshark prints these booleans as 1/0 or True/False depending on version.
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes"}


def resolve_tshark_executable(explicit_path: str | None = None) -> str:
    """Return a usable tshark path, or raise `TsharkNotInstalledError`.

    An explicit path may be the executable or the directory that contains it.
    pyshark's own error lists internal search paths, which is a poor message
    for the dashboard, so we translate it.
    """
    if explicit_path is not None and explicit_path.strip():
        return _explicit_tshark_path(Path(explicit_path.strip()).expanduser())
    try:
        return _find_tshark_on_path()
    except ImportError as exc:
        raise TsharkNotInstalledError(
            "Could not import pyshark, so tshark cannot be started. " + _TSHARK_INSTALL_HINT
        ) from exc


def _explicit_tshark_path(candidate: Path) -> str:
    binary_name = "tshark.exe" if os.name == "nt" else "tshark"
    if candidate.is_dir():
        candidate = candidate / binary_name
    if not candidate.is_file():
        raise TsharkNotInstalledError(
            f"tshark was not found at '{candidate}'. " + _TSHARK_INSTALL_HINT
        )
    if not os.access(candidate, os.X_OK):
        raise TsharkNotInstalledError(
            f"tshark at '{candidate}' is not executable. " + _TSHARK_INSTALL_HINT
        )
    return str(candidate)


def _find_tshark_on_path() -> str:
    from pyshark.tshark.tshark import TSharkNotFoundException, get_process_path

    try:
        return get_process_path()
    except TSharkNotFoundException as exc:
        raise TsharkNotInstalledError(_TSHARK_INSTALL_HINT) from exc


def _top_counts(values: Iterable[str], top_n: int) -> list[tuple[str, int]]:
    counts = Counter(values)
    ranking = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return ranking[:top_n]


def _layer_text(packet: Any, layer_names: tuple[str, ...], field: str) -> str | None:
    for layer_name in layer_names:
        layer = getattr(packet, layer_name, None)
        if layer is None:
            continue
        text = _text(getattr(layer, field, None))
        if text is not None:
            return text
    return None


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        # tshark can emit a field twice. The first value is the one Wireshark
        # shows for the outer packet we are summarizing.
        if not value:
            return None
        value = value[0]
    text = str(value).strip()
    return text or None


def _optional_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = _text(value)
    if text is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _event_loop_for_tshark() -> asyncio.AbstractEventLoop:
    """Return a loop pyshark can drive with run_until_complete.

    get_event_loop() warns on Python 3.12 when nothing is running, and a
    running loop cannot be nested. A fresh loop avoids both problems.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        _prefer_safe_child_watcher(loop)
        return loop
    loop = asyncio.new_event_loop()
    _prefer_safe_child_watcher(loop)
    return loop


def _prefer_safe_child_watcher(loop: asyncio.AbstractEventLoop) -> None:
    """Use the child watcher pyshark recommends, when this Python still has it.

    The default watcher can report a successful tshark exit as a crash.
    Python 3.14 removed SafeChildWatcher, so the lookup stays optional.
    """
    if os.name == "nt":
        return
    watcher_cls = getattr(asyncio, "SafeChildWatcher", None)
    if watcher_cls is None:
        return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            watcher = watcher_cls()
            asyncio.set_child_watcher(watcher)
            watcher.attach_loop(loop)
    except (RuntimeError, NotImplementedError, AttributeError):
        return


def _close_capture(capture: Any) -> None:
    close = getattr(capture, "close", None)
    if close is None:
        return
    try:
        close()
    except Exception:
        # A capture that failed before tshark started can raise on close.
        # The read error is the one the caller should see.
        return
