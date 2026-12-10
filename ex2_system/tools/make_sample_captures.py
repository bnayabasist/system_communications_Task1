# tools/make_sample_captures.py
"""
Record the three Part B scenarios automatically on Linux (loopback "lo").

This is a DEVELOPER helper: it produces small sample captures so the
dashboard's flow analyzer can be tested without Wireshark. The captures for
the submission are recorded by hand in Wireshark with the interactive
client, as the assignment asks (see README.md, "Part B").

Needs dumpcap (comes with Wireshark/tshark) and permission to capture on lo.

    python tools/make_sample_captures.py --out ../tests/fixtures
"""
import argparse
import os
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import client  # noqa: E402

PY = sys.executable
SERVER_PORT, PROXY_PORT = 5555, 5554


def wait_port(port: int) -> None:
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"nothing listens on {port}")


def start(args) -> subprocess.Popen:
    return subprocess.Popen([PY, *args], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def capture(path: str) -> subprocess.Popen:
    proc = subprocess.Popen(["dumpcap", "-q", "-i", "lo", "-f", "tcp port 5554 or tcp port 5555", "-w", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)  # dumpcap needs a moment before it sees packets
    return proc


def stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


def ask(conn: client.Connection, expr: str) -> None:
    conn.request(client.build_calc_request(expr, True, conn.new_id()))
    time.sleep(0.3)  # human-like spacing so the requests are easy to see


def scenario1(out: str) -> None:
    server = start(["server.py", "--port", str(SERVER_PORT)])
    wait_port(SERVER_PORT)
    cap = capture(os.path.join(out, "scenario1_server_only.pcapng"))
    with client.Connection("127.0.0.1", SERVER_PORT) as conn:
        ask(conn, "sin(2+3*4)")
        ask(conn, "sin(2+3*4)")
        ask(conn, "1 < 2 and not 3 > 4")
    time.sleep(0.5)
    stop(cap)
    stop(server)


def scenario2(out: str) -> None:
    server = start(["server.py", "--port", str(SERVER_PORT)])
    proxy = start(["proxy.py", "--listen-port", str(PROXY_PORT), "--server-port", str(SERVER_PORT)])
    wait_port(SERVER_PORT)
    wait_port(PROXY_PORT)
    cap = capture(os.path.join(out, "scenario2_with_proxy.pcapng"))
    with client.Connection("127.0.0.1", PROXY_PORT) as conn:
        ask(conn, "sqrt(16)")
        ask(conn, "sqrt(16)")
        ask(conn, "2**10 % 7")
    time.sleep(0.5)
    stop(cap)
    stop(proxy)
    stop(server)


def scenario3(out: str) -> None:
    server = start(["server.py", "--port", str(SERVER_PORT)])
    proxy = start(["proxy.py", "--listen-port", str(PROXY_PORT), "--server-port", str(SERVER_PORT)])
    wait_port(SERVER_PORT)
    wait_port(PROXY_PORT)
    cap = capture(os.path.join(out, "scenario3_server_down.pcapng"))
    with client.Connection("127.0.0.1", PROXY_PORT) as conn:
        ask(conn, "max(3, 7) * 2")
        stop(server)
        time.sleep(0.5)
        ask(conn, "max(3, 7) * 2")
        ask(conn, "min(3, 7) * 2")
    time.sleep(0.5)
    stop(cap)
    stop(proxy)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "captures_sample"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    for run in (scenario1, scenario2, scenario3):
        run(args.out)
        print(f"done: {run.__name__}")


if __name__ == "__main__":
    main()
