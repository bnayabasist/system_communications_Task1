# tests/test_ex2_extra.py
"""
Our own tests, on top of the course's test_smoke.py.

They cover what the smoke tests leave out: TCP framing edge cases (half a
message, two messages in one segment), boolean semantics, the limits of the
evaluator, the proxy's hit marker / bypass / error policy, a disconnect in the
middle of a message, and scenario 3 (server stopped, proxy still answers).

Run from ex2_system/:   python -m pytest tests
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client  # noqa: E402
import common  # noqa: E402
import proxy  # noqa: E402
import server  # noqa: E402

HOST = "127.0.0.1"


def _start(target, *args):
    """Start server.serve / proxy.serve in a thread; return its stop event."""
    stop, ready = threading.Event(), threading.Event()
    threading.Thread(target=target, args=args, kwargs={"stop_event": stop, "ready_event": ready},
                     daemon=True).start()
    assert ready.wait(3), "component did not start"
    return stop


@pytest.fixture(scope="module")
def system():
    """One server (5611) and one proxy (5610) for the tests in this module."""
    stop_server = _start(server.serve, HOST, 5611, 16)
    stop_proxy = _start(proxy.serve, HOST, 5610, HOST, 5611, 16)
    yield {"server": 5611, "proxy": 5610}
    stop_proxy.set()
    stop_server.set()


# ------------------------------------------------------------- framing ----
class FakeSocket:
    """Feeds recv() from a list of chunks, like TCP segments arriving."""

    def __init__(self, chunks):
        self.chunks = list(chunks)

    def recv(self, _n):
        return self.chunks.pop(0) if self.chunks else b""


def test_message_split_over_several_segments():
    line, rest = common.recv_line(FakeSocket([b'{"a"', b': 1', b'}\n']), b"")
    assert json.loads(line) == {"a": 1} and rest == b""


def test_two_messages_in_one_segment():
    sock = FakeSocket([b'{"n": 1}\n{"n": 2}\n'])
    first, rest = common.recv_line(sock, b"")
    second, rest = common.recv_line(sock, rest)
    assert json.loads(first)["n"] == 1 and json.loads(second)["n"] == 2 and rest == b""


def test_close_in_the_middle_of_a_message_returns_none_and_the_partial_bytes():
    line, rest = common.recv_line(FakeSocket([b'{"mode": "ca']), b"")
    assert line is None and rest == b'{"mode": "ca'


def test_oversized_message_is_rejected():
    big = b"x" * (common.MAX_MESSAGE_BYTES + 10)
    with pytest.raises(common.MessageTooLarge):
        common.recv_line(FakeSocket([big]), b"")


# ------------------------------------------------------------ evaluator ----
@pytest.mark.parametrize("expr, expected", [
    ("1 < 2", True),
    ("1 < 2 < 3", True),
    ("3 > 2 > 2", False),
    ("not (1 == 1)", False),
    ("1 and 2", True),          # always a boolean, never 2
    ("0 or 0", False),
    ("0 and 1/0", False),       # short circuit: no division error
    ("1 or 1/0", True),
    ("not True", False),
])
def test_boolean_results_are_json_booleans(expr, expected):
    result = server.safe_eval_expr(expr)
    assert isinstance(result, bool) and result is expected


def test_numbers_stay_numbers():
    assert server.safe_eval_expr("1+2*3") == 7.0
    assert isinstance(server.safe_eval_expr("1+2*3"), float)


@pytest.mark.parametrize("expr", ["9**9**9", "", "   ", "1/0", "sqrt(-1)", "__import__('os')",
                                  "1 is 1", "x + 1", "1" * 600, "max(a=1)", "exp(1000)"])
def test_dangerous_or_invalid_expressions_raise(expr):
    with pytest.raises((ValueError, SyntaxError, ZeroDivisionError, OverflowError, TypeError)):
        server.safe_eval_expr(expr)


def test_cache_key_ignores_options_id_and_spacing():
    a = {"mode": "calc", "data": {"expr": "1+2"}, "options": {"cache": True}, "id": 1}
    b = {"id": 9, "options": {"cache": False}, "data": {"expr": " 1 + 2 "}, "mode": "calc"}
    c = {"mode": "calc", "data": {"expr": "1+3"}}
    assert common.canonical_cache_key(a) == common.canonical_cache_key(b)
    assert common.canonical_cache_key(a) != common.canonical_cache_key(c)


# ---------------------------------------------------------- server I/O ----
def test_server_echoes_id_and_reports_result_type(system):
    with client.Connection(HOST, system["server"]) as c:
        r = c.request(client.build_calc_request("2 > 1", request_id=42))
    assert r["id"] == 42 and r["result"] is True and r["meta"]["result_type"] == "boolean"


def test_error_responses_have_codes_and_keep_the_connection(system):
    with client.Connection(HOST, system["server"]) as c:
        bad_json = c.send_raw_line("{not json")
        unknown = c.request({"mode": "banana", "data": {}})
        bad_expr = c.request(client.build_calc_request("1/0"))
        still_ok = c.request(client.build_calc_request("2+2"))
    assert bad_json["code"] == common.BAD_JSON
    assert unknown["code"] == common.UNKNOWN_MODE
    assert bad_expr["code"] == common.BAD_EXPRESSION
    assert still_ok["ok"] and still_ok["result"] == 4.0


def test_disconnect_mid_message_does_not_hurt_other_clients(system):
    raw = socket.create_connection((HOST, system["server"]))
    raw.sendall(b'{"mode": "calc", "data": {"ex')
    raw.close()  # no newline ever arrives
    time.sleep(0.1)
    with client.Connection(HOST, system["server"]) as c:
        r = c.request(client.build_calc_request("5*5"))
    assert r["ok"] and r["result"] == 25.0


def test_requests_sent_back_to_back_get_answers_in_order(system):
    """Two requests in ONE send(): the server must split them by the newline."""
    with client.Connection(HOST, system["server"]) as c:
        both = (json.dumps(client.build_calc_request("1+1", request_id=1)) + "\n"
                + json.dumps(client.build_calc_request("2+2", request_id=2)) + "\n")
        c.sock.sendall(both.encode())
        first, c.buf = common.recv_line(c.sock, c.buf)
        second, c.buf = common.recv_line(c.sock, c.buf)
    assert json.loads(first)["id"] == 1 and json.loads(second)["id"] == 2


def test_gpt_stub_without_key(system, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with client.Connection(HOST, system["server"]) as c:
        r = c.request(client.build_gpt_request("say hi", use_cache=False))
    assert r["ok"] and r["meta"]["gpt_source"] == "stub"


# ---------------------------------------------------------------- proxy ----
def test_proxy_marks_its_own_hits(system):
    with client.Connection(HOST, system["proxy"]) as c:
        first = c.request(client.build_calc_request("7*6", request_id=1))
        second = c.request(client.build_calc_request("7 * 6", request_id=2))
    assert first["meta"]["proxy_cache"] == "miss" and first["meta"]["cache_layer"] is None
    assert second["meta"]["proxy_cache"] == "hit" and second["meta"]["cache_layer"] == "proxy"
    assert second["id"] == 2 and second["result"] == 42.0


def test_proxy_cache_false_bypasses_the_cache(system):
    with client.Connection(HOST, system["proxy"]) as c:
        c.request(client.build_calc_request("3**3"))
        r = c.request(client.build_calc_request("3**3", use_cache=False))
    assert r["meta"]["proxy_cache"] == "bypass"


def test_proxy_does_not_cache_errors(system):
    with client.Connection(HOST, system["proxy"]) as c:
        first = c.request(client.build_calc_request("1/0"))
        second = c.request(client.build_calc_request("1/0"))
    assert not first["ok"] and second.get("meta", {}).get("proxy_cache") != "hit"


def test_proxy_answers_bad_json_itself(system):
    with client.Connection(HOST, system["proxy"]) as c:
        r = c.send_raw_line("not json at all")
    assert r["code"] == common.BAD_JSON


def test_lru_evicts_the_least_recently_used():
    cache = proxy.ProxyCache(2)
    cache.put("a", {"v": 1})
    cache.put("b", {"v": 2})
    cache.get("a")              # a is now the most recent
    cache.put("c", {"v": 3})    # evicts b
    assert cache.get("b") is None and cache.get("a") == {"v": 1} and cache.get("c") == {"v": 3}


def test_scenario3_server_down_cached_still_served_new_gets_error():
    """The server runs as its own process, so stopping it really closes its sockets."""
    server_path = os.path.join(os.path.dirname(__file__), "..", "server.py")
    proc = subprocess.Popen([sys.executable, server_path, "--port", "5621"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stop_proxy = _start(proxy.serve, HOST, 5620, HOST, 5621, 16)
    try:
        for _ in range(50):  # wait until the server process listens
            try:
                socket.create_connection((HOST, 5621), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        with client.Connection(HOST, 5620) as c:
            warm = c.request(client.build_calc_request("sqrt(81)"))
            proc.terminate()
            proc.wait(5)
            cached = c.request(client.build_calc_request("sqrt(81)"))
            new = c.request(client.build_calc_request("sqrt(82)"))
            still_open = c.request(client.build_calc_request("sqrt(81)"))
        assert warm["ok"] and warm["meta"]["proxy_cache"] == "miss"
        assert cached["ok"] and cached["meta"]["cache_layer"] == "proxy"
        assert new["ok"] is False and new["code"] == common.SERVER_UNAVAILABLE
        assert still_open["ok"]  # the client connection survived the error
    finally:
        stop_proxy.set()
        if proc.poll() is None:
            proc.kill()
