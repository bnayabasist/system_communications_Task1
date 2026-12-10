# client.py
"""
EX2 - JSON-over-TCP client

Two ways to use it:

  one-shot (handy for scripts and for the examples in the assignment):
      python client.py --host 127.0.0.1 --port 5555 --mode calc --expr "1+2*3"
      python client.py --host 127.0.0.1 --port 5555 --mode gpt  --prompt "count to 10"

  interactive (no --mode): a menu that sends many requests over ONE
  connection without restarting the client:
      python client.py --host 127.0.0.1 --port 5554

The client does not know (or care) whether host:port is the real server or
the proxy - that is the whole point of the proxy being protocol-compatible.

GIVEN by the course skeleton:
    build_calc_request / build_gpt_request  - request dicts (CHANGED: optional id)
    PRESET_EXPRESSIONS                      - ready-made expressions for the menu
    print_response                          - pretty printer (CHANGED: one summary line)
    main                                    - argument parsing and routing

COMPLETED by us (search for "COMPLETED"):
    TODO 1  recv_line()            -> common.py (shared framing)
    TODO 2  Connection.request()   send one request, wait for its ONE response
    TODO 3  Connection.close()     clean close: shutdown(SHUT_WR) -> FIN, then close
    TODO 4  interactive_loop()     menu: preset / typed expression / GPT / raw line / quit
"""
import argparse
import json
import socket
import sys
from typing import Any, Dict, Optional

from common import recv_line  # noqa: F401  (re-exported: the course tests call client.recv_line)
from common import send_json

# A few expressions the user can pick from the menu (GIVEN).
PRESET_EXPRESSIONS = [
    "1+2*3",
    "sin(max(2, 3*4, 5) / 7) * 3",
    "sqrt(16) + 2**10 % 7",
    "1 < 2 and 3 >= 4",
    "not (pi > 3) or e < 3",
    "1 < 2 < 3",
]


# ======================================================================
# Request builders (GIVEN - CHANGED: optional request id, see protocol.md)
# ======================================================================
def build_calc_request(expr: str, use_cache: bool = True, request_id: Optional[int] = None) -> Dict[str, Any]:
    req: Dict[str, Any] = {"mode": "calc", "data": {"expr": expr}, "options": {"cache": use_cache}}
    if request_id is not None:
        req["id"] = request_id
    return req


def build_gpt_request(prompt: str, use_cache: bool = True, request_id: Optional[int] = None) -> Dict[str, Any]:
    req: Dict[str, Any] = {"mode": "gpt", "data": {"prompt": prompt}, "options": {"cache": use_cache}}
    if request_id is not None:
        req["id"] = request_id
    return req


def describe_source(resp: Dict[str, Any]) -> str:
    """One human line: who produced this answer (uses meta.cache_layer)."""
    meta = resp.get("meta") or {}
    layer = meta.get("cache_layer")
    if layer == "proxy":
        return "answered by the PROXY cache (the server was not contacted)"
    if layer == "server":
        return "answered by the SERVER cache"
    return "computed by the server"


def print_response(resp: Optional[Dict[str, Any]]) -> None:
    if resp is None:
        print("!! no response (connection closed by the other side)")
        return
    print(json.dumps(resp, ensure_ascii=False, indent=2))
    if resp.get("ok"):
        print(f"-> {describe_source(resp)}")
    else:
        print(f"-> error {resp.get('code', '')}: {resp.get('error')}")


# ======================================================================
# One open connection (COMPLETED - TODO 2, TODO 3)
# ======================================================================
class Connection:
    """
    ONE TCP connection to the server or the proxy, plus the receive buffer
    that framing needs between calls. Open it once, send many requests,
    then close it - that is what "persistent connection" means.
    """

    def __init__(self, host: str, port: int, timeout: float = 30.0):
        # A real GPT call can take several seconds - the timeout is generous.
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        self.next_id = 1
        self._closed = False

    def new_id(self) -> int:
        """Request ids count 1, 2, 3 ... per connection (easy to follow in Wireshark)."""
        request_id = self.next_id
        self.next_id += 1
        return request_id

    def request(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        COMPLETED (TODO 2): send `payload` as ONE framed message and return
        the ONE response dict, or None if the connection closed first.

        * socket.timeout is raised to the caller: after a timeout we cannot
          know whether a late answer is still on its way, so the interactive
          loop stops instead of pairing the next request with an old reply.
        * a reply that is not JSON becomes a local error dict, so the user
          sees what happened instead of a traceback.
        """
        send_json(self.sock, payload)
        line, self.buf = recv_line(self.sock, self.buf)
        if line is None:
            return None
        try:
            resp = json.loads(line.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            return {"ok": False, "code": "CLIENT_BAD_REPLY", "error": f"reply is not valid JSON: {exc}"}
        if not isinstance(resp, dict):
            return {"ok": False, "code": "CLIENT_BAD_REPLY", "error": "reply is not a JSON object"}
        return resp

    def send_raw_line(self, text: str) -> Optional[Dict[str, Any]]:
        """Send any text as one line (menu option 5: shows how errors look on the wire)."""
        self.sock.sendall(text.replace("\n", " ").encode("utf-8") + b"\n")
        line, self.buf = recv_line(self.sock, self.buf)
        if line is None:
            return None
        try:
            return json.loads(line.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {"ok": False, "code": "CLIENT_BAD_REPLY", "error": line.decode("utf-8", "replace")}

    def close(self) -> None:
        """
        COMPLETED (TODO 3): shutdown(SHUT_WR) sends our FIN first, so the
        server's recv() returns b"" and its loop ends cleanly (in Wireshark:
        FIN from the client, then FIN from the server). Closing twice is safe.
        """
        if self._closed:
            return
        self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # already reset by the other side
        try:
            self.sock.close()
        except OSError:
            pass

    # Allow `with Connection(...) as c:`
    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def request(host: str, port: int, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One-shot helper: open, send one request, close. Used by --mode."""
    with Connection(host, port) as conn:
        return conn.request(payload)


# ======================================================================
# Interactive mode (COMPLETED - TODO 4)
# ======================================================================
MENU = """
--- EX2 client -------------------------------------------
  1) calc  - pick a preset expression
  2) calc  - type an expression (arithmetic or logical)
  3) gpt   - type a prompt
  4) toggle cache option (currently: {cache})
  5) send a raw line (to test error handling, e.g. broken JSON)
  q) quit
----------------------------------------------------------
> """


def _ask(prompt: str) -> Optional[str]:
    """input() that returns None on Ctrl+D / Ctrl+C instead of raising."""
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _pick_preset() -> Optional[str]:
    for number, expr in enumerate(PRESET_EXPRESSIONS, start=1):
        print(f"  {number}) {expr}")
    choice = _ask("expression number> ")
    if choice is None:
        return None
    choice = choice.strip()
    if not choice.isdigit() or not 1 <= int(choice) <= len(PRESET_EXPRESSIONS):
        print("!! please type one of the numbers above")
        return None
    return PRESET_EXPRESSIONS[int(choice) - 1]


def interactive_loop(conn: Connection) -> None:
    """
    COMPLETED (TODO 4). Every request goes over the SAME `conn`.
    Empty input or a wrong menu key just shows the menu again.
    If the other side closes the connection (request() -> None) we tell the
    user and stop: reconnecting silently would hide what happened, and the
    assignment captures want one connection per scenario.
    """
    use_cache = True
    while True:
        choice = _ask(MENU.format(cache="on" if use_cache else "off"))
        if choice is None:
            return
        choice = choice.strip().lower()
        payload: Optional[Dict[str, Any]] = None
        raw_text: Optional[str] = None

        if choice == "q":
            return
        if choice == "1":
            expr = _pick_preset()
            if expr is not None:
                payload = build_calc_request(expr, use_cache, conn.new_id())
        elif choice == "2":
            expr = _ask("expression> ")
            if expr is None:
                return
            if expr.strip():
                payload = build_calc_request(expr.strip(), use_cache, conn.new_id())
            else:
                print("!! empty expression")
        elif choice == "3":
            prompt = _ask("prompt> ")
            if prompt is None:
                return
            if prompt.strip():
                payload = build_gpt_request(prompt.strip(), use_cache, conn.new_id())
            else:
                print("!! empty prompt")
        elif choice == "4":
            use_cache = not use_cache
            print(f"cache option is now {'on' if use_cache else 'off'}")
        elif choice == "5":
            raw_text = _ask("raw line> ")
            if raw_text is None:
                return
        elif choice:
            print("!! unknown choice")

        if payload is None and raw_text is None:
            continue
        try:
            if payload is not None:
                print(f">> {json.dumps(payload, ensure_ascii=False)}")
                resp = conn.request(payload)
            else:
                resp = conn.send_raw_line(raw_text or "")
        except socket.timeout:
            print("!! no answer within the timeout; closing this connection")
            return
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError) as exc:
            print(f"!! connection lost ({type(exc).__name__})")
            return
        print_response(resp)
        if resp is None:
            return


# ======================================================================
# Entry point (GIVEN - CHANGED: friendlier errors)
# ======================================================================
def main() -> None:
    ap = argparse.ArgumentParser(description="EX2 client (calc / gpt over JSON TCP)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5555, help="server or proxy port")
    ap.add_argument("--mode", choices=["calc", "gpt"], help="one-shot mode; omit for the interactive menu")
    ap.add_argument("--expr", help="expression for --mode calc")
    ap.add_argument("--prompt", help="prompt for --mode gpt")
    ap.add_argument("--no-cache", action="store_true", help="send options.cache=false")
    args = ap.parse_args()

    try:
        if args.mode is None:
            with Connection(args.host, args.port) as conn:
                print(f"connected to {args.host}:{args.port} (one TCP connection for the whole session)")
                interactive_loop(conn)
            print("connection closed")
            return

        if args.mode == "calc":
            if not args.expr:
                sys.exit("Missing --expr")
            payload = build_calc_request(args.expr, not args.no_cache, 1)
        else:
            if not args.prompt:
                sys.exit("Missing --prompt")
            payload = build_gpt_request(args.prompt, not args.no_cache, 1)

        print_response(request(args.host, args.port, payload))
    except ConnectionRefusedError:
        sys.exit(f"Could not connect to {args.host}:{args.port} - is the server/proxy running?")
    except socket.timeout:
        sys.exit("No answer within the timeout.")


if __name__ == "__main__":
    main()
