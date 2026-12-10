# EX2 - client, proxy and server (Part A)

A calculator and GPT service over raw TCP sockets with our own JSON
protocol. The protocol (framing, fields, errors, caches) is in
[protocol.md](protocol.md). Python 3.10 or newer; the three programs use
only the standard library.

```
client  --TCP:5554-->  proxy  --TCP:5555-->  server
client  -----------TCP:5555----------------> server   (without the proxy)
```

## Files

| File | From the skeleton | What we added or changed |
| --- | --- | --- |
| `server.py` | LRU cache, arithmetic evaluator, GPT stub, request dispatch, accept loop | Persistent connection and error handling, comparisons and `and/or/not`, booleans as JSON `true/false`, limits (`9**9**9`), error codes, request `id`, real GPT when a key exists, Ctrl+C on Windows |
| `client.py` | Request builders, preset expressions, menu text, CLI | `Connection.request()` / `close()`, interactive loop on one connection, menu option 5 (send a raw line to test errors), a line saying who answered |
| `proxy.py` | CLI, listening socket, thread per client | Cache key, LRU `ProxyCache`, one persistent upstream connection per client, hit / miss / bypass / server-down logic, hit marker in `meta` |
| `common.py` | (new) | Framing (`recv_line`, `send_json`), error shape, cache key: shared by all three |
| `protocol.md` | (new) | The protocol |
| `tests/test_smoke.py` | Course smoke tests | Unchanged, all pass |
| `tests/test_ex2_extra.py` | (new) | 37 more tests: framing, booleans, limits, proxy policy, scenario 3 |
| `tools/make_sample_captures.py` | (new) | Records the three scenarios on Linux, for testing the dashboard only |

## Install

```bash
cd ex2_system
pip install -r requirements.txt     # optional: only for real GPT answers and the tests
```

Real GPT answers (optional): copy `.example.env` to `.env` in this folder and
set `OPENAI_API_KEY`. Without a key the server answers with the stub, and
`meta.gpt_source` says `"stub"`. Never commit or submit `.env`.

## Run

Each program in its own terminal, from `ex2_system/`.

```bash
python server.py --host 127.0.0.1 --port 5555 --cache-size 128
python proxy.py --listen-port 5554 --server-port 5555 --cache-size 64
```

One-shot client (opens a connection, sends one request, closes):

```bash
python client.py --host 127.0.0.1 --port 5555 --mode calc --expr "1+2*3"
python client.py --host 127.0.0.1 --port 5555 --mode gpt --prompt "count to 10"
python client.py --host 127.0.0.1 --port 5554 --mode calc --expr "sqrt(16)"
python client.py --host 127.0.0.1 --port 5554 --mode calc --expr "sqrt(16)" --no-cache
```

Interactive client (many requests over ONE connection, `q` to quit):

```bash
python client.py --host 127.0.0.1 --port 5555     # directly to the server
python client.py --host 127.0.0.1 --port 5554     # through the proxy
```

After every answer the client prints who produced it: computed by the
server, the server cache, or the proxy cache.

## Tests

```bash
cd ex2_system
python -m pytest tests
```

44 tests: the 7 course smoke tests (unchanged) and 37 of ours.

## Part B: recording the three scenarios

On Windows choose **Adapter for loopback traffic capture** in Wireshark.
Capture filter: `tcp port 5554 or tcp port 5555`. To read the JSON:
right-click a packet, **Follow > TCP Stream**.

1. **Server only.** Start the server. Start capturing. Run the interactive
   client on port 5555. Send preset 1, preset 1 again, then preset 4. Quit
   with `q`. Stop and save as `scenario1_server_only.pcapng`. The second
   answer has `"cache_layer": "server"`.
2. **Server and proxy.** Restart the server (its cache is empty again) and
   start the proxy. Start capturing. Interactive client on port 5554: send
   preset 3, preset 3 again, then preset 2. Quit. Save as
   `scenario2_with_proxy.pcapng`. On port 5555 there are only two requests:
   the repeated one never reached the server, and its answer has
   `"cache_layer": "proxy"`.
3. **Server stopped.** Server and proxy running. Start capturing.
   Interactive client on port 5554: send preset 1. Stop the server with
   Ctrl+C and check that its window shows `listening socket closed` and the
   prompt is back. Send preset 1 again (answered from the proxy cache), then
   preset 2 (not cached: `SERVER_UNAVAILABLE`). Quit. Save as
   `scenario3_server_down.pcapng`. The capture shows the proxy trying to
   reach port 5555 and getting a reset.
