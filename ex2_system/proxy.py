# proxy.py
"""
EX2 - Caching proxy

        client  <--TCP-->  proxy  <--TCP-->  server

Run:
    python proxy.py --listen-port 5554 --server-port 5555 --cache-size 64
    python client.py --host 127.0.0.1 --port 5554 --mode calc --expr "sqrt(16)"

The proxy speaks the SAME application protocol as the server (protocol.md),
so the client cannot tell them apart. It does not copy bytes blindly: it
reads ONE complete request (framing), looks it up in its own cache and
    * HIT  -> answers the client itself; the server is never contacted
    * MISS -> forwards the request, stores a successful answer, replies
    * server down -> cached requests still work; others get SERVER_UNAVAILABLE

GIVEN by the course skeleton:
    argument parsing, the listening socket, one thread per client connection,
    the overall shape of handle_client().

COMPLETED by us (search for "COMPLETED"):
    TODO 1  recv_line()          -> common.py (same framing everywhere)
    TODO 2  cache_key()          -> common.canonical_cache_key (mode + data only)
    TODO 3  ProxyCache           LRU on OrderedDict, thread safe, hit/miss counters
    TODO 4  forward_to_server()  ONE persistent upstream connection per client
                                 (UpstreamConnection), opened on the first miss
    TODO 5  handle_client()      hit / miss / bypass / server-down logic
"""
import argparse
import collections
import copy
import json
import logging
import socket
import threading
import time
from typing import Any, Dict, Optional

from common import (
    BAD_JSON, BAD_REQUEST, MESSAGE_TOO_LARGE, SERVER_UNAVAILABLE,
    MessageTooLarge, canonical_cache_key, make_error, recv_line, send_json,
)

log = logging.getLogger("proxy")

UPSTREAM_TIMEOUT = 30.0  # seconds; a real GPT answer can take a while


# ======================================================================
# Cache (COMPLETED - TODO 2, TODO 3)
# ======================================================================
def cache_key(request: Dict[str, Any]) -> str:
    """
    COMPLETED (TODO 2). Same rule as the server, so both layers agree on
    "the same request" (details in common.canonical_cache_key / protocol.md):
    mode + data only, options and id ignored, calc compared by parsed AST.
    options.cache == false is handled in handle_client(): such a request is
    neither read from nor stored in the cache.
    """
    return canonical_cache_key(request)


class ProxyCache:
    """
    COMPLETED (TODO 3): Least Recently Used eviction.

    An OrderedDict keeps keys in usage order: get() and put() move a key to
    the end, and when we are over capacity we drop the FIRST key, the one
    nobody asked for the longest. Why LRU: repeated questions tend to come in
    bursts (the same student retrying the same expression), so recent keys
    are the ones most likely to be asked again. One lock protects the dict
    and the counters, because every client thread shares this object.
    """

    def __init__(self, capacity: int):
        self.capacity = max(1, capacity)
        self.hits = 0
        self.misses = 0
        self._lock = threading.Lock()
        self._entries: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if key not in self._entries:
                self.misses += 1
                return None
            self.hits += 1
            self._entries.move_to_end(key)
            return copy.deepcopy(self._entries[key])

    def put(self, key: str, response: Dict[str, Any]) -> None:
        with self._lock:
            self._entries[key] = copy.deepcopy(response)
            self._entries.move_to_end(key)
            while len(self._entries) > self.capacity:
                evicted, _ = self._entries.popitem(last=False)
                log.info("cache full: evicted the least recently used entry")

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


# ======================================================================
# Upstream (COMPLETED - TODO 4)
# ======================================================================
class UpstreamConnection:
    """
    ONE persistent TCP connection from the proxy to the server, owned by one
    client thread. Decision (protocol.md): it is opened lazily on the first
    cache MISS - a client whose requests are all hits never makes the proxy
    connect at all - and reused for every later miss, so Wireshark shows a
    single proxy->server handshake per client instead of one per request.
    If the server restarted in between, the old socket is dead: we reconnect
    once and retry, then give up (the server is really down).
    """

    def __init__(self, server_host: str, server_port: int):
        self.server_host = server_host
        self.server_port = server_port
        self.sock: Optional[socket.socket] = None
        self.buf = b""

    def _connect(self) -> None:
        self.sock = socket.create_connection((self.server_host, self.server_port), timeout=UPSTREAM_TIMEOUT)
        self.buf = b""
        log.info("opened upstream connection to %s:%d", self.server_host, self.server_port)

    def _exchange(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        assert self.sock is not None
        send_json(self.sock, request)
        line, self.buf = recv_line(self.sock, self.buf)
        if line is None:
            return None
        resp = json.loads(line.decode("utf-8"))
        return resp if isinstance(resp, dict) else None

    def forward(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Send ONE request and return the ONE response, or None if the server is unreachable."""
        for attempt in (1, 2):
            try:
                if self.sock is None:
                    self._connect()
                resp = self._exchange(request)
                if resp is not None:
                    return resp
                log.warning("server closed the upstream connection before answering")
            except (OSError, ValueError) as exc:  # refused, reset, timeout, bad JSON
                log.warning("upstream attempt %d failed: %s", attempt, type(exc).__name__)
            self.close()
        return None

    def close(self) -> None:
        if self.sock is None:
            return
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        self.sock = None
        self.buf = b""


def forward_to_server(upstream: UpstreamConnection, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """COMPLETED (TODO 4): thin wrapper kept so the skeleton's name still exists."""
    return upstream.forward(request)


# ======================================================================
# Per-client loop (COMPLETED - TODO 5)
# ======================================================================
def _with_request_id(resp: Dict[str, Any], request: Dict[str, Any]) -> Dict[str, Any]:
    """A cached answer may come from another client: give it THIS request's id."""
    resp.pop("id", None)
    if request.get("id") is not None:
        resp["id"] = request["id"]
    return resp


def handle_client(conn: socket.socket, addr, cache: ProxyCache,
                  server_host: str, server_port: int) -> None:
    """
    Serve ONE client connection: many requests, one response each.

    COMPLETED (TODO 5) - decisions (also in protocol.md):
      a. broken JSON / not an object: the proxy answers BAD_JSON / BAD_REQUEST
         itself. Forwarding bytes we cannot parse would only waste a round trip.
      b. options.cache == false: forwarded, NOT stored, meta.proxy_cache="bypass".
      c. HIT: the stored answer is sent with meta.from_cache=true and
         meta.cache_layer="proxy". Nothing is sent to the server, which is
         exactly what scenario 2 shows in Wireshark.
      d. MISS: forwarded over the client's upstream connection. Only ok=true
         answers are stored: an error may be temporary (server down) or the
         client's fault, and caching it would repeat it forever.
      e. server down on a MISS: SERVER_UNAVAILABLE error, the client
         connection stays open (scenario 3).
    """
    peer = f"{addr[0]}:{addr[1]}"
    log.info("+ connection from %s", peer)
    conn.settimeout(None)
    upstream = UpstreamConnection(server_host, server_port)
    buf = b""
    try:
        with conn:
            while True:
                try:
                    line, buf = recv_line(conn, buf)
                except MessageTooLarge as exc:
                    send_json(conn, make_error(MESSAGE_TOO_LARGE, f"Message too large: {exc}"))
                    break
                if line is None:
                    if buf.strip():
                        log.warning("%s disconnected in the middle of a message (%d bytes discarded)",
                                    peer, len(buf))
                    break
                if not line.strip():
                    continue

                started = time.perf_counter()
                try:
                    request = json.loads(line.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    send_json(conn, make_error(BAD_JSON, f"Malformed JSON: {exc}"))
                    continue
                if not isinstance(request, dict):
                    send_json(conn, make_error(BAD_REQUEST, "Bad request: expected a JSON object"))
                    continue

                options = request.get("options") or {}
                use_cache = not (isinstance(options, dict) and options.get("cache") is False)
                key = cache_key(request)

                if use_cache:
                    cached = cache.get(key)
                    if cached is not None:
                        resp = _with_request_id(cached, request)
                        resp.setdefault("meta", {})
                        resp["meta"].update({
                            "from_cache": True,
                            "cache_layer": "proxy",
                            "proxy_cache": "hit",
                            "took_ms": int((time.perf_counter() - started) * 1000),
                        })
                        send_json(conn, resp)
                        log.info("%s HIT  (hits=%d misses=%d)", peer, cache.hits, cache.misses)
                        continue

                resp = forward_to_server(upstream, request)
                if resp is None:
                    send_json(conn, make_error(
                        SERVER_UNAVAILABLE,
                        "The server is unreachable and this request is not in the proxy cache",
                        request.get("id")))
                    log.warning("%s MISS and the server is down", peer)
                    continue

                if use_cache and resp.get("ok") is True:
                    cache.put(key, resp)
                resp = _with_request_id(resp, request)
                if isinstance(resp.get("meta"), dict):
                    resp["meta"]["proxy_cache"] = "miss" if use_cache else "bypass"
                send_json(conn, resp)
                log.info("%s %s (hits=%d misses=%d)", peer, "MISS" if use_cache else "BYPASS",
                         cache.hits, cache.misses)
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
        log.warning("%s connection lost: %s", peer, type(exc).__name__)
    except OSError as exc:
        log.warning("%s socket error: %s", peer, exc)
    finally:
        upstream.close()  # the client left: release our server connection too
    log.info("- connection from %s closed  (hits=%d, misses=%d)", peer, cache.hits, cache.misses)


# ======================================================================
# Accept loop (GIVEN - CHANGED like server.serve: Ctrl+C on Windows, test hooks)
# ======================================================================
def serve(listen_host: str, listen_port: int, server_host: str, server_port: int,
          cache_size: int, stop_event: Optional[threading.Event] = None,
          ready_event: Optional[threading.Event] = None) -> None:
    cache = ProxyCache(cache_size)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((listen_host, listen_port))
        srv.listen(16)
        srv.settimeout(1.0)
        log.info("%s:%d -> %s:%d (cache size=%d)", listen_host, listen_port, server_host, server_port, cache_size)
        if ready_event is not None:
            ready_event.set()
        try:
            while stop_event is None or not stop_event.is_set():
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle_client,
                                 args=(conn, addr, cache, server_host, server_port),
                                 daemon=True).start()
        except KeyboardInterrupt:
            log.info("shutting down (hits=%d, misses=%d)", cache.hits, cache.misses)


def main() -> None:
    ap = argparse.ArgumentParser(description="EX2 caching proxy")
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-port", type=int, default=5554)
    ap.add_argument("--server-host", default="127.0.0.1")
    ap.add_argument("--server-port", type=int, default=5555)
    ap.add_argument("--cache-size", type=int, default=64)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [proxy] %(message)s", datefmt="%H:%M:%S")
    serve(args.listen_host, args.listen_port, args.server_host, args.server_port, args.cache_size)


if __name__ == "__main__":
    main()
