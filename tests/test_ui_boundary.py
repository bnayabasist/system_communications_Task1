"""The UI stays on dataclasses and does not import pyshark."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.core.models import CaptureSummary, EndpointCount, ProtocolCount
from src.core.pcap_loader import EmptyCaptureError, PcapFileNotFoundError, PcapLoader
from src.ui.app import load_selected_capture, resolve_capture_location

_REPO_ROOT = Path(__file__).resolve().parents[1]


def test_only_the_loader_imports_pyshark() -> None:
    offenders: list[str] = []
    for path in (_REPO_ROOT / "src").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            imported = ""
            if isinstance(node, ast.Import):
                imported = " ".join(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported = node.module
            else:
                continue
            if imported == "pyshark" or imported.startswith("pyshark."):
                if path.name != "pcap_loader.py":
                    offenders.append(str(path))
    assert offenders == []


def test_importing_the_ui_does_not_load_pyshark() -> None:
    script = "\n".join(
        [
            "import src.ui.app",
            "import sys",
            "raise SystemExit(0 if 'pyshark' not in sys.modules else 1)",
        ]
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_REPO_ROOT)
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=_REPO_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


def test_missing_selection_matches_the_loader_error() -> None:
    with pytest.raises(PcapFileNotFoundError, match="PCAP file not found"):
        resolve_capture_location(None, "   ")


def test_typed_path_is_not_deleted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "keep.pcap"
    target.write_bytes(b"abc")
    seen: dict[str, Path] = {}

    def fake_load(self: PcapLoader, path: Path, top_n: int = 10) -> CaptureSummary:
        seen["path"] = Path(path)
        return _summary()

    monkeypatch.setattr(PcapLoader, "load_summary", fake_load)
    summary = load_selected_capture(None, f"  {target}  ")
    assert summary.packet_count == 1
    assert seen["path"] == target
    assert target.is_file()


def test_upload_is_preferred_and_removed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    written: dict[str, Path] = {}

    def fake_write(name: str, payload: bytes) -> Path:
        path = tmp_path / name
        path.write_bytes(payload)
        written["path"] = path
        return path

    def fake_load(self: PcapLoader, path: Path, top_n: int = 10) -> CaptureSummary:
        assert Path(path).read_bytes() == b"pcap-bytes"
        return _summary()

    monkeypatch.setattr("src.ui.app._write_temp_capture", fake_write)
    monkeypatch.setattr(PcapLoader, "load_summary", fake_load)

    class _Upload:
        name = "demo.pcap"

        def getvalue(self) -> bytes:
            return b"pcap-bytes"

    user_file = tmp_path / "ignored.pcap"
    user_file.write_bytes(b"do-not-read")
    summary = load_selected_capture(_Upload(), str(user_file))
    assert summary.packet_count == 1
    assert not written["path"].exists()
    assert user_file.is_file()


def test_empty_upload_is_rejected_and_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    removed: list[Path] = []

    def spy_remove(path: Path) -> None:
        removed.append(path)
        assert path.stat().st_size == 0
        path.unlink(missing_ok=True)

    monkeypatch.setattr("src.ui.app._remove_quiet", spy_remove)

    class _Upload:
        name = "empty.pcap"

        def getvalue(self) -> bytes:
            return b""

    with pytest.raises(EmptyCaptureError, match="empty"):
        load_selected_capture(_Upload(), "")
    assert len(removed) == 1
    assert not removed[0].exists()


def _summary() -> CaptureSummary:
    return CaptureSummary(
        packet_count=1,
        start_time=1.0,
        end_time=1.0,
        duration_seconds=0.0,
        top_endpoints=(EndpointCount("10.0.0.1", 1),),
        top_protocols=(ProtocolCount("TCP", 1),),
    )
