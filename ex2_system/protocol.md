# EX2 application protocol

The client, the proxy and the server all speak this protocol over TCP.
The proxy speaks it on both sides, so the client cannot tell whether it
talks to the server (port 5555) or to the proxy (port 5554).

## 1. Framing: where a message ends

**One message = one JSON object encoded in UTF-8, followed by one newline
byte (`\n`, 0x0A).**

TCP delivers a stream of bytes, not messages. One `send()` on one side can
arrive as two `recv()` calls on the other side (half a message each), and
two quick `send()` calls can arrive in one `recv()`. So the receiver keeps
a buffer and cuts it at each `\n` (`common.recv_line`). Bytes after the
newline stay in the buffer for the next message.

Why a newline and not a length prefix:

- `json.dumps` never writes a raw newline: a newline inside a string is
  escaped as the two characters `\n`. A raw 0x0A can only be the delimiter.
- The messages stay readable in Wireshark's *Follow TCP Stream*: one line
  per request or response.
- A length prefix would also work, but it is binary and harder to type or
  inspect by hand.

Rules that follow from the framing:

| Situation | What the receiver does |
| --- | --- |
| Line longer than 64 KiB (`MAX_MESSAGE_BYTES`) | Error `MESSAGE_TOO_LARGE`, then closes: the next boundary cannot be trusted |
| Empty line | Ignored, no response |
| Line ending in `\r\n` | The `\r` is removed (Windows tools) |
| Peer closes with part of a message in the buffer | Disconnect in the middle of a message: no response, a log line, the connection is released |

## 2. Requests

```json
{"id": 1, "mode": "calc", "data": {"expr": "sin(2+3*4)"}, "options": {"cache": true}}
{"id": 2, "mode": "gpt",  "data": {"prompt": "Write a short summary about computer networks"}, "options": {}}
```

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `mode` | string | yes | `"calc"` or `"gpt"` |
| `data` | object | yes | `{"expr": string}` for calc, `{"prompt": string}` for gpt |
| `options` | object | no | `{"cache": bool}`; default `true` |
| `id` | number or string | no | Chosen by the client; copied into the response |

**`id` (added by us).** On one persistent connection the responses come
back in order, so the id is not needed for correctness. It makes a capture
easy to read: request `"id": 2` and the response with `"id": 2` are a pair,
even when the proxy answered from a cache entry stored for another client.
The interactive client numbers requests 1, 2, 3 ... per connection.

**`options.cache`.** `false` means "compute it again": the request is not
looked up in a cache and its answer is not stored, at the server and at
the proxy.

### Calculator expressions

Numbers, `+ - * / // % **`, parentheses, `pi`, `e`, `sin cos tan sqrt log
exp abs max min`, the comparisons `< <= == != > >=` (chains like `1 < 2 < 3`
work), `and`, `or`, `not`, and the literals `True` / `False`.

- Comparisons and logical operators always produce a **boolean**:
  `1 and 2` is `true` (Python would give `2`).
- `and` / `or` short-circuit like Python: `0 and 1/0` is `false`, not a
  division error.
- Limits, so one request cannot freeze the server: at most 500 characters,
  exponent at most 1000 (`9**9**9` is rejected), results above 1e300,
  `nan` and `inf` are errors.
- Nothing is passed to `eval()`. The expression is parsed with `ast` and
  only the nodes above are evaluated.

## 3. Responses

Every complete request gets exactly one response, in order.

### Success

```json
{"ok": true, "result": 7.0, "id": 1,
 "meta": {"from_cache": false, "cache_layer": null, "took_ms": 0, "result_type": "number"}}
```

| Field | Meaning |
| --- | --- |
| `ok` | `true` |
| `result` | Number (always a JSON float, `7` is sent as `7.0`), boolean (`true` / `false`), or text for gpt |
| `id` | The request's `id`, when it had one |
| `meta.from_cache` | `true` when any cache produced the answer |
| `meta.cache_layer` | Which cache: `"server"`, `"proxy"`, or `null` when the server computed it |
| `meta.took_ms` | Time spent by the component that answered |
| `meta.result_type` | `"number"`, `"boolean"` or `"text"` (added so the client never guesses) |
| `meta.gpt_source` | gpt only: `"api"` (real model) or `"stub"` (no key, or the API failed) |
| `meta.proxy_cache` | Added only by the proxy: `"hit"`, `"miss"` or `"bypass"` |

**How a boolean is returned:** as a JSON boolean in `result`, with
`meta.result_type = "boolean"`. `1 < 2` answers `"result": true`, never `1.0`.

### Error

```json
{"ok": false, "error": "Bad expression: division by zero", "code": "BAD_EXPRESSION", "id": 3}
```

| `code` | Sent by | When |
| --- | --- | --- |
| `BAD_JSON` | server, proxy | The line is not valid JSON (the connection stays open) |
| `BAD_REQUEST` | server, proxy | Not a JSON object, missing `expr` / `prompt`, wrong field types |
| `UNKNOWN_MODE` | server | `mode` is not `calc` or `gpt` |
| `BAD_EXPRESSION` | server | Syntax error, forbidden construct, division by zero, math domain error, limits |
| `MESSAGE_TOO_LARGE` | server, proxy | Line over 64 KiB; the connection is closed after this response |
| `SERVER_UNAVAILABLE` | proxy | Cache miss and the server cannot be reached |
| `INTERNAL_ERROR` | server | An unexpected bug; the connection stays open |

`error` is a sentence for people, `code` is for programs. `id` is present
when the request was parsed far enough to read it.

## 4. Connections

- **Client to server or proxy:** one TCP connection for the whole session.
  The client sends a request, reads its response, and may send the next one.
  It ends the session with `shutdown(SHUT_WR)` (FIN) and `close()`. The
  server closes only when the client closes, or after `MESSAGE_TOO_LARGE`.
- **Proxy to server:** one persistent connection per client connection.
  It is opened on the first cache miss (a client whose requests are all
  hits never makes the proxy connect) and reused for later misses. When the
  client leaves, the proxy closes it too. If it broke (the server
  restarted), the proxy reconnects once and retries; if that fails, the
  answer is `SERVER_UNAVAILABLE`.

## 5. Caches

There are two independent caches. Both use the same key.

### Cache key

`mode` + `data`, nothing else:

- `options` and `id` are not part of the key: they do not change the answer.
- For calc the expression is parsed and the key holds its syntax tree
  (`ast.dump`). `1+2`, `1 + 2` and `(1+2)` are one entry. Deleting spaces
  instead would be wrong: `not 1` would become `not1`.
- For gpt the prompt is used as written, apart from surrounding spaces:
  different wording may deserve a different answer.
- The key is `json.dumps(..., sort_keys=True)`, so the order of fields in
  the request does not matter.

### Server cache

The skeleton's `LRUCache` (capacity `--cache-size`, default 128). Only
successful answers are stored. A hit returns `from_cache: true`,
`cache_layer: "server"`.

### Proxy cache

`ProxyCache`, our own, capacity `--cache-size` (default 64). Eviction is
**LRU (least recently used)**: entries sit in an `OrderedDict` in order of
use; every hit or store moves the key to the end, and when the cache is
full the first key (unused for the longest time) is dropped. Repeated
questions tend to come close together, so recently used entries are the
ones most likely to be asked again. One lock protects the dictionary and
the hit / miss counters, which all client threads share.

| Case | What the proxy does | What the client sees |
| --- | --- | --- |
| Hit | Answers from its cache, sends nothing to the server | `from_cache: true`, `cache_layer: "proxy"`, `proxy_cache: "hit"` |
| Miss | Forwards, stores the answer if `ok` is `true`, replies | The server's meta + `proxy_cache: "miss"` |
| `options.cache` is `false` | Forwards, stores nothing | `proxy_cache: "bypass"` |
| Miss, server down | Replies with an error | `code: "SERVER_UNAVAILABLE"`, connection stays open |

Errors are never cached: they may be temporary (server down) and caching
them would repeat them.

### Telling the two caches apart in a capture

- **Proxy hit:** on the client-to-proxy stream (port 5554) a request and a
  response with `"cache_layer": "proxy"`, and **no packets at all** on the
  proxy-to-server stream (port 5555) at that time.
- **Server hit:** the request is visible on both streams, and the server's
  response carries `"cache_layer": "server"`.
