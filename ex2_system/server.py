# server.py
"""
EX2 - Application-layer lab: JSON-over-TCP server

Run:
    python server.py --host 127.0.0.1 --port 5555 --cache-size 128

The server accepts TCP connections, reads application-layer messages (ONE
JSON object per line, terminated by "\\n" - see protocol.md) and answers each
one with exactly one JSON response. Two request types: mode="calc" and
mode="gpt".

GIVEN by the course skeleton (kept, small changes marked "CHANGED"):
    LRUCache        - small LRU cache based on OrderedDict (server-side cache).
    safe_eval_expr  - safe ARITHMETIC evaluation using the `ast` module. No eval()!
    call_gpt        - stub that answers without any API key.
    handle_request  - validates a parsed request dict and dispatches to calc / gpt.
    send_json       - serialises a response dict and writes it to the socket.
    serve           - accept loop, one thread per client connection.

COMPLETED by us (search for "COMPLETED"):
    TODO 1  recv_line()      -> moved to common.py (shared with client and proxy)
    TODO 2  handle_client()  persistent connection + error handling
    TODO 3  _eval_node()     comparisons (< <= == != > >=) and and / or / not
    TODO 4  safe_eval_expr() booleans travel as JSON true/false, numbers as numbers
    TODO 5  call_gpt()       real model when OPENAI_API_KEY is set, stub otherwise
    extra   limits against expressions that would freeze the server (9**9**9)
"""
import argparse
import ast
import collections
import json
import logging
import math
import operator
import os
import socket
import threading
import time
from typing import Any, Dict, Optional, Tuple

from common import (
    BAD_EXPRESSION, BAD_JSON, BAD_REQUEST, INTERNAL_ERROR, MESSAGE_TOO_LARGE,
    UNKNOWN_MODE, MessageTooLarge, canonical_cache_key, make_error, recv_line, send_json,
)

log = logging.getLogger("server")


# ======================================================================
# LRU cache (GIVEN)
# ======================================================================
class LRUCache:
    """
    Minimal LRU cache built on OrderedDict.

    * get() moves the key to the "most recently used" end.
    * set() inserts/updates and evicts the LEAST recently used entry
      (the one at the front) when capacity is exceeded.
    """

    def __init__(self, capacity: int = 128):
        self.capacity = capacity
        self._d: "collections.OrderedDict[str, Any]" = collections.OrderedDict()
        self._lock = threading.Lock()  # several client threads share one cache

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            if key not in self._d:
                return None
            self._d.move_to_end(key)
            return self._d[key]

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._d[key] = value
            self._d.move_to_end(key)
            if len(self._d) > self.capacity:
                self._d.popitem(last=False)

    def __len__(self) -> int:
        return len(self._d)


# ======================================================================
# Safe expression evaluation (GIVEN for arithmetic, COMPLETED for booleans)
# ======================================================================
# We never call eval(). The expression is parsed into an AST and only the
# node types / operators / functions listed below are allowed. Anything
# else raises ValueError, which handle_request turns into an error response.

# COMPLETED (extra): limits. Without them "9**9**9" or a 1 MB expression keeps
# a server thread busy for minutes. The values are generous for a calculator.
MAX_EXPR_CHARS = 500
MAX_POWER_EXPONENT = 1000
MAX_ABS_RESULT = 1e300

_ALLOWED_FUNCS = {
    "sin": math.sin, "cos": math.cos, "tan": math.tan, "sqrt": math.sqrt,
    "log": math.log, "exp": math.exp, "max": max, "min": min, "abs": abs,
}
_ALLOWED_CONSTS = {"pi": math.pi, "e": math.e}

# Arithmetic operators: binary (BinOp) and unary (UnaryOp).
_ALLOWED_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: operator.pow, ast.USub: operator.neg, ast.UAdd: operator.pos,
    # COMPLETED (TODO 3): `not x` is ast.UnaryOp(op=ast.Not()). It is a unary
    # operator like `-x`, so it lives here. operator.not_ always returns a bool.
    ast.Not: operator.not_,
}

# COMPLETED (TODO 3): the six comparison operators.
_ALLOWED_CMP_OPS: Dict[type, Any] = {
    ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Eq: operator.eq, ast.NotEq: operator.ne,
    ast.Gt: operator.gt, ast.GtE: operator.ge,
}


def _check_number(value: Any) -> Any:
    """Reject results that JSON cannot carry (nan, inf) or that are absurdly large."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise ValueError("result is not a finite number")
    if isinstance(value, (int, float)) and abs(value) > MAX_ABS_RESULT:
        raise ValueError("result is too large")
    return value


def _safe_pow(base: Any, exponent: Any) -> Any:
    """`**` with a cap on the exponent, so 9**9**9 is an error, not a frozen thread."""
    if isinstance(exponent, (int, float)) and abs(exponent) > MAX_POWER_EXPONENT:
        raise ValueError(f"exponent larger than {MAX_POWER_EXPONENT} is not allowed")
    return operator.pow(base, exponent)


def _eval_node(node: ast.AST) -> Any:
    """Recursively evaluate a restricted AST node."""
    # --- numbers --------------------------------------------------------
    if isinstance(node, ast.Constant):
        # CHANGED: bool is a subclass of int, so True / False pass this check.
        # We accept them on purpose: they are useful in logic ("not True").
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("illegal constant type")

    # --- named constants (pi, e) ---------------------------------------
    if isinstance(node, ast.Name):
        if node.id in _ALLOWED_CONSTS:
            return _ALLOWED_CONSTS[node.id]
        raise ValueError(f"unknown symbol {node.id!r}")

    # --- unary / binary arithmetic (and `not`) --------------------------
    if isinstance(node, ast.UnaryOp) and type(node.op) in _ALLOWED_OPS:
        return _check_number(_ALLOWED_OPS[type(node.op)](_eval_node(node.operand)))

    if isinstance(node, ast.BinOp) and type(node.op) in _ALLOWED_OPS:
        left, right = _eval_node(node.left), _eval_node(node.right)
        if isinstance(node.op, ast.Pow):
            return _check_number(_safe_pow(left, right))
        return _check_number(_ALLOWED_OPS[type(node.op)](left, right))

    # --- function calls -------------------------------------------------
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _ALLOWED_FUNCS:
            raise ValueError("illegal function call")
        if node.keywords:
            raise ValueError("keyword arguments are not allowed")
        args = [_eval_node(a) for a in node.args]
        return _check_number(_ALLOWED_FUNCS[node.func.id](*args))

    # --- COMPLETED (TODO 3): comparisons ---------------------------------
    # `1 < 2 < 3` is ONE Compare node: ops=[Lt, Lt], comparators=[2, 3] and it
    # means (1 < 2) and (2 < 3). Like Python we stop at the first False and
    # evaluate each middle operand only once.
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left)
        for op, right_node in zip(node.ops, node.comparators):
            if type(op) not in _ALLOWED_CMP_OPS:
                raise ValueError("illegal comparison operator")
            right = _eval_node(right_node)
            if not _ALLOWED_CMP_OPS[type(op)](left, right):
                return False
            left = right
        return True

    # --- COMPLETED (TODO 3): and / or ------------------------------------
    # `a and b and c` is ONE BoolOp with values=[a, b, c].
    # Decision (protocol.md): we short-circuit like Python, so
    # "0 and 1/0" is false and not a division error, BUT the result is always
    # a boolean: "1 and 2" is true (Python would return 2). A logical operator
    # answering a number would surprise a calculator user.
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            for value_node in node.values:
                if not _eval_node(value_node):
                    return False
            return True
        if isinstance(node.op, ast.Or):
            for value_node in node.values:
                if _eval_node(value_node):
                    return True
            return False

    raise ValueError("illegal expression")


def safe_eval_expr(expr: str):
    """
    Parse `expr` and evaluate it safely (no eval()).

    Raises SyntaxError (cannot parse) or ValueError (parsed, but not allowed)
    - both are turned into an error response by handle_request().

    COMPLETED (TODO 4): the skeleton forced every result to float, so `1 < 2`
    came back as 1.0. Now:
        * a boolean result stays a Python bool -> JSON true / false
        * a numeric result is a float -> JSON number (7 is sent as 7.0)
    The response also carries meta.result_type ("number" / "boolean") so the
    client never has to guess. Edge cases handled: empty string, very long
    input, 9**9**9, division by zero, sqrt(-1), nan/inf.
    """
    expr = expr.strip()
    if not expr:
        raise ValueError("empty expression")
    if len(expr) > MAX_EXPR_CHARS:
        raise ValueError(f"expression longer than {MAX_EXPR_CHARS} characters")
    tree = ast.parse(expr, mode="eval")
    value = _eval_node(tree.body)
    if isinstance(value, bool):
        return value
    return float(_check_number(value))


# ======================================================================
# GPT component (GIVEN stub + COMPLETED optional real implementation)
# ======================================================================
def _load_dotenv() -> None:
    """Read .env next to this file if python-dotenv is installed (optional)."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))


def gpt_stub(prompt: str) -> str:
    """Default fallback so the whole system runs WITHOUT an API key (GIVEN)."""
    return f"[GPT-STUB] Received a prompt of {len(prompt)} characters."


def call_gpt(prompt: str) -> Tuple[str, str]:
    """
    COMPLETED (TODO 5). Returns (answer_text, source) where source is
    "api" or "stub".

    * No OPENAI_API_KEY in the environment / .env  -> the stub (GIVEN).
    * Key present -> one chat completion with a short timeout. The key is read
      from the environment only; it never appears in code, logs or responses.
    * Any API error (no network, bad key, quota) -> the stub, and the error
      is logged. The system must keep working without the external service.
    Privacy: only the prompt the user typed is sent - nothing else.
    """
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return gpt_stub(prompt), "stub"
    try:
        from openai import OpenAI
    except ImportError:
        log.warning("OPENAI_API_KEY is set but the openai package is missing; using the stub")
        return gpt_stub(prompt), "stub"
    try:
        client = OpenAI(api_key=api_key, timeout=20.0)
        completion = client.chat.completions.create(
            model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300,
        )
        text = (completion.choices[0].message.content or "").strip()
        return (text or gpt_stub(prompt)), ("api" if text else "stub")
    except Exception as exc:  # network, auth, quota ... never crash the server
        log.warning("GPT API call failed (%s); using the stub", type(exc).__name__)
        return gpt_stub(prompt), "stub"


# ======================================================================
# Request handling (GIVEN - CHANGED to match our protocol.md)
# ======================================================================
def handle_request(msg: Any, cache: LRUCache) -> Dict[str, Any]:
    """
    Take ONE parsed request and return ONE response dict.
    Pure application logic: no sockets here, which makes it easy to test.

    CHANGED vs the skeleton:
      * errors carry a machine `code` (common.make_error)
      * the optional request `id` is echoed back
      * the cache key ignores `options` and `id` (common.canonical_cache_key)
      * meta.cache_layer says WHICH cache answered ("server" here; the proxy
        writes "proxy") and meta.result_type says number / boolean / text
      * only successful answers are cached
    """
    if not isinstance(msg, dict):
        return make_error(BAD_REQUEST, "Bad request: expected a JSON object")

    request_id = msg.get("id")
    mode = msg.get("mode")
    data = msg.get("data")
    options = msg.get("options", {})
    if data is None:
        data = {}
    if options is None:
        options = {}
    if not isinstance(data, dict) or not isinstance(options, dict):
        return make_error(BAD_REQUEST, "Bad request: 'data' and 'options' must be JSON objects", request_id)
    if mode not in ("calc", "gpt"):
        return make_error(UNKNOWN_MODE, f"Bad request: unknown mode {mode!r} (expected 'calc' or 'gpt')", request_id)
    use_cache = options.get("cache", True)
    if not isinstance(use_cache, bool):
        return make_error(BAD_REQUEST, "Bad request: options.cache must be true or false", request_id)

    started = time.perf_counter()
    cache_key = canonical_cache_key(msg)

    def ok(result: Any, from_cache: bool, extra: Dict[str, Any]) -> Dict[str, Any]:
        meta = {
            "from_cache": from_cache,
            "cache_layer": "server" if from_cache else None,
            "took_ms": int((time.perf_counter() - started) * 1000),
        }
        meta.update(extra)
        resp: Dict[str, Any] = {"ok": True, "result": result, "meta": meta}
        if request_id is not None:
            resp["id"] = request_id
        return resp

    if use_cache:
        hit = cache.get(cache_key)
        if hit is not None:  # stored value is (result, extra_meta)
            result, extra = hit
            return ok(result, True, extra)

    try:
        if mode == "calc":
            expr = data.get("expr")
            if not expr or not isinstance(expr, str):
                return make_error(BAD_REQUEST, "Bad request: 'expr' is required (string)", request_id)
            result = safe_eval_expr(expr)
            extra = {"result_type": "boolean" if isinstance(result, bool) else "number"}
        else:
            prompt = data.get("prompt")
            if not prompt or not isinstance(prompt, str) or not prompt.strip():
                return make_error(BAD_REQUEST, "Bad request: 'prompt' is required (string)", request_id)
            result, source = call_gpt(prompt)
            extra = {"result_type": "text", "gpt_source": source}
    except (SyntaxError, ValueError, ZeroDivisionError, OverflowError, TypeError) as e:
        return make_error(BAD_EXPRESSION, f"Bad expression: {e}", request_id)

    if use_cache:
        cache.set(cache_key, (result, extra))
    return ok(result, False, extra)


# ======================================================================
# Per-connection loop (COMPLETED - TODO 2)
# ======================================================================
def handle_client(conn: socket.socket, addr, cache: LRUCache) -> None:
    """
    Serve ONE client for the whole lifetime of its connection.

    COMPLETED (TODO 2):
      * persistent: keep reading requests until the client closes (FIN)
      * malformed JSON -> BAD_JSON error, connection stays open (the newline
        framing still tells us where the next message starts)
      * oversized message -> MESSAGE_TOO_LARGE error, then close (we cannot
        find the next message boundary safely)
      * disconnect in the middle of a message -> NO response; log, clean up
      * reset / socket errors -> log, never crash the thread
      * every complete request gets EXACTLY one response
    """
    peer = f"{addr[0]}:{addr[1]}"
    log.info("+ connection from %s", peer)
    conn.settimeout(None)  # accepted sockets must block, whatever the listener uses
    buf = b""
    served = 0
    try:
        with conn:
            while True:
                try:
                    line, buf = recv_line(conn, buf)
                except MessageTooLarge as exc:
                    log.warning("%s sent an oversized message (%s); closing", peer, exc)
                    send_json(conn, make_error(MESSAGE_TOO_LARGE, f"Message too large: {exc}"))
                    break
                if line is None:
                    if buf.strip():
                        # The client sent part of a message and then disconnected.
                        # Nobody is left to read an answer, so we only log it.
                        log.warning("%s disconnected in the middle of a message (%d bytes discarded)",
                                    peer, len(buf))
                    break

                if not line.strip():
                    continue  # an empty line is not a request; ignore it

                try:
                    msg = json.loads(line.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    log.info("%s sent malformed JSON: %s", peer, exc)
                    send_json(conn, make_error(BAD_JSON, f"Malformed JSON: {exc}"))
                    continue

                try:
                    resp = handle_request(msg, cache)
                except Exception:  # a bug must not kill the connection silently
                    log.exception("unexpected error while handling a request from %s", peer)
                    resp = make_error(INTERNAL_ERROR, "Internal server error")
                send_json(conn, resp)
                served += 1
                log.info("%s request #%d mode=%s ok=%s from_cache=%s",
                         peer, served, msg.get("mode") if isinstance(msg, dict) else None,
                         resp.get("ok"), resp.get("meta", {}).get("from_cache"))
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
        log.warning("%s connection lost: %s", peer, type(exc).__name__)
    except OSError as exc:
        log.warning("%s socket error: %s", peer, exc)
    log.info("- connection from %s closed (%d requests served)", peer, served)


# ======================================================================
# Accept loop (GIVEN - CHANGED)
# ======================================================================
def serve(host: str, port: int, cache_size: int,
          stop_event: Optional[threading.Event] = None,
          ready_event: Optional[threading.Event] = None) -> None:
    """
    CHANGED:
      * the listening socket has a 1 s timeout. On Windows a blocking
        accept() ignores Ctrl+C, which scenario 3 needs; the timeout lets the
        loop notice KeyboardInterrupt (and `stop_event`, used by the tests).
      * ready_event is set once we are listening (tests wait for it).
    """
    cache = LRUCache(cache_size)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(16)
        srv.settimeout(1.0)
        log.info("listening on %s:%d (cache size=%d)", host, port, cache_size)
        if ready_event is not None:
            ready_event.set()
        try:
            while stop_event is None or not stop_event.is_set():
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle_client, args=(conn, addr, cache), daemon=True).start()
        except KeyboardInterrupt:
            # Scenario 3: Ctrl+C stops the server while the proxy keeps running.
            log.info("shutting down (Ctrl+C)")
    log.info("listening socket closed")


def main() -> None:
    ap = argparse.ArgumentParser(description="EX2 JSON-over-TCP server (calc / gpt)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5555)
    ap.add_argument("--cache-size", type=int, default=128)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [server] %(message)s", datefmt="%H:%M:%S")
    _load_dotenv()
    serve(args.host, args.port, args.cache_size)


if __name__ == "__main__":
    main()
