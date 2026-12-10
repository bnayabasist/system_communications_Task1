# common.py
"""
EX2 - code shared by server.py, client.py and proxy.py (NOT part of the skeleton).

The skeleton had three copies of the same framing TODO (one per file). Three
copies drift apart, so the framing and the cache-key rule live here once and
every component imports them. See protocol.md for the rules in prose.

Contents:
    MAX_MESSAGE_BYTES   - upper bound for one message (protects memory)
    MessageTooLarge     - raised when a peer sends a line longer than that
    recv_line()         - framing: read ONE newline-terminated message
    send_json()         - framing: write ONE message
    make_error()        - the single error-response shape used everywhere
    canonical_cache_key - what makes two requests "the same request"
"""
import ast
import json
import socket
from typing import Any, Dict, Optional, Tuple

# One message = one JSON object + b"\n". json.dumps() escapes every newline
# inside strings as the two characters "\n", so a raw 0x0A byte can only be
# the delimiter. 64 KiB is far more than any calc/gpt request needs; without
# a limit a peer that never sends "\n" would make us buffer forever.
MAX_MESSAGE_BYTES = 64 * 1024
RECV_CHUNK = 4096

# Error codes used in error responses (documented in protocol.md).
BAD_JSON = "BAD_JSON"
BAD_REQUEST = "BAD_REQUEST"
UNKNOWN_MODE = "UNKNOWN_MODE"
BAD_EXPRESSION = "BAD_EXPRESSION"
MESSAGE_TOO_LARGE = "MESSAGE_TOO_LARGE"
SERVER_UNAVAILABLE = "SERVER_UNAVAILABLE"
INTERNAL_ERROR = "INTERNAL_ERROR"


class MessageTooLarge(Exception):
    """The peer sent more than MAX_MESSAGE_BYTES without a newline."""


def recv_line(sock: socket.socket, buf: bytes) -> Tuple[Optional[bytes], bytes]:
    """
    Read ONE complete message from a TCP byte stream.

    Returns (line, leftover):
        line     - the message WITHOUT the trailing b"\\n"
        leftover - bytes that already arrived and belong to the NEXT message(s);
                   the caller passes them back as `buf` on the next call.

    Returns (None, leftover) when the peer closed the connection before a
    full message arrived. If leftover is non-empty at that point the peer
    disconnected in the MIDDLE of a message; the caller decides what to do
    (the server logs it and sends nothing back).

    Why a loop: TCP does not keep send() boundaries. One recv() can hold half
    a message, exactly one, or one and a half. We only trust the delimiter.
    """
    while True:
        newline_at = buf.find(b"\n")
        if newline_at != -1:
            line, rest = buf[:newline_at], buf[newline_at + 1:]
            if len(line) > MAX_MESSAGE_BYTES:
                raise MessageTooLarge(f"message of {len(line)} bytes exceeds {MAX_MESSAGE_BYTES}")
            # Tolerate "\r\n" (e.g. a Windows tool such as ncat): strip one "\r".
            if line.endswith(b"\r"):
                line = line[:-1]
            return line, rest
        if len(buf) > MAX_MESSAGE_BYTES:
            raise MessageTooLarge(f"no newline within {MAX_MESSAGE_BYTES} bytes")
        chunk = sock.recv(RECV_CHUNK)
        if not chunk:  # b"" = the peer sent FIN (orderly close)
            return None, buf
        buf += chunk


def send_json(sock: socket.socket, obj: Dict[str, Any]) -> None:
    """Serialise `obj` as ONE line and write all of it (sendall loops for us)."""
    data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    sock.sendall(data)


def make_error(code: str, message: str, request_id: Any = None) -> Dict[str, Any]:
    """
    The one error shape of the whole system:
        {"ok": false, "error": "<human readable>", "code": "<MACHINE_CODE>", "id": ...}
    `error` stays a plain string (that is what the skeleton tests check);
    `code` lets a program react without parsing English text.
    """
    resp: Dict[str, Any] = {"ok": False, "error": message, "code": code}
    if request_id is not None:
        resp["id"] = request_id
    return resp


def canonical_cache_key(request: Dict[str, Any]) -> str:
    """
    Identify "the same request" for caching (used by the server AND the proxy).

    Rules (also in protocol.md):
      * Only `mode` + `data` matter. `options` ({"cache": ...}) and `id` do not
        change the answer, so they are NOT part of the key.
      * For calc, the expression is parsed and the key uses the AST, so
        "1+2", "1 + 2" and "(1+2)" are one entry, but "not 1" and "not(1)"
        are compared by meaning, not by deleting spaces (which would break
        "not 1" -> "not1"). An expression that does not parse keeps its raw
        stripped text (it will be an error, and errors are never cached).
      * For gpt, the prompt is used as-is apart from surrounding whitespace:
        a different wording may get a different answer.
      * json.dumps(sort_keys=True) makes {"a":1,"b":2} == {"b":2,"a":1}.
    """
    mode = request.get("mode")
    data = request.get("data")
    if not isinstance(data, dict):
        data = {}
    normalised: Dict[str, Any] = {}
    if mode == "calc" and isinstance(data.get("expr"), str):
        expr = data["expr"].strip()
        try:
            normalised["expr_ast"] = ast.dump(ast.parse(expr, mode="eval").body)
        except SyntaxError:
            normalised["expr"] = expr
    elif mode == "gpt" and isinstance(data.get("prompt"), str):
        normalised["prompt"] = data["prompt"].strip()
    else:
        normalised = data
    return json.dumps({"mode": mode, "data": normalised}, sort_keys=True, ensure_ascii=False)
