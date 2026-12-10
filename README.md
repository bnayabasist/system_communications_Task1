# PCAP Dashboard

Streamlit overview for a packet capture. It loads a PCAP or PCAPNG with
pyshark (tshark) and shows packet count, start, end, duration, top
endpoints, and top protocols.

HTTP requests are paired with responses and listed in a table. One Plotly
chart shows response time per transaction, or the protocol mix when the
capture has no HTTP timings. A question box answers from those transactions
and cites frame numbers. The capture file is not sent. The analyzer registry
is in place so a new analyzer does not need a new branch in the Streamlit
entry point.

## Run

Python 3.11 or newer, and Wireshark so that `tshark` exists. An API key
is not required. From the repository folder:

- Windows: double-click `run.bat`, or in PowerShell run `.\run.bat`
- macOS and Linux: `./run.sh`

The script creates `.venv`, installs the packages, copies `.env.example`
to `.env` when `.env` is missing, and opens the page. Leave the window
open. Do not type `streamlit` by itself: on Windows that command is not
on PATH. The script calls it through the virtualenv Python.

pyshark does not decode packets. It runs the `tshark` executable from
Wireshark. Check it with `tshark -v`. If that works, leave `TSHARK_PATH`
empty in `.env`. If it does not, set `TSHARK_PATH` to the executable file:

- Windows: `C:\Program Files\Wireshark\tshark.exe`
- macOS: `/Applications/Wireshark.app/Contents/MacOS/tshark`
- Linux: `/usr/bin/tshark`

A folder is accepted when `tshark` (or `tshark.exe`) sits directly inside
it. The app reads `.env` from the repository root, so the variable does
not have to be exported in the shell. A missing `tshark` is reported as
text, not as a pyshark traceback.

Upload a `.pcap`, `.pcapng`, or `.cap` file, or type a path and press
**Load capture**. Scroll past Top protocols. Below that are the chart,
the HTTP transaction table, and **Question**. Pick a row in **Select a
transaction** to see its fields. A red bar, and the flag `HTTP error`,
means status 400 or higher. `uncertain match` means the request had no
response.

Under **Question**, type a question and press **Ask**. The answer, the
evidence frames, and a confidence score use the transactions on the page.
**Use the API** stays off. Ask then answers on this machine. Check it
only when `OPENAI_API_KEY` is set in `.env`, and start `run.bat` again
after saving the key. With no key, Ask stays local.

## Flows (V2, task 2)

Below the V1 sections, **Flows (V2)** lists every TCP and UDP flow in the
capture. Load one of the EX2 captures (for example
`tests/fixtures/scenario2_with_proxy.pcapng`) and pick a flow in **Select a
flow**. The page shows the client and the server, start, end, packet
count, a chart and a table of the first 30 packets, the basic features, the
extra features with a sentence on what each one tells, and a CSV download
of the features of every flow.

Definitions used by `src/analyzers/flow_analyzer.py`:

- **Flow**: TCP or UDP plus the two IP:port endpoints, in either order. A
  new SYN on a tuple whose connection already ended starts a new flow.
  Packets without ports (ARP, ICMP) are not part of any flow.
- **Client**: the side that sent the SYN (or received the SYN-ACK). Without
  a handshake: the side with a port below 1024 is the server; otherwise the
  higher (ephemeral) port is the client; on a tie, whoever sent first. The
  rule that decided is shown as **Client by**.
- **Direction**: +1 client to server, -1 server to client.
- **Window**: the first 30 packets. Size is the IP total length, so
  loopback (4-byte header on Windows) and Ethernet (14 bytes) captures
  compare. Packets without payload (ACK, SYN, FIN) are included. A flow
  with fewer packets is padded with size 0, direction 0, IAT 0, and
  `real_packets` says how many are real.
- **Basic features**: size, direction and IAT of each of the 30 packets,
  packets and bytes per direction, duration of the window.
- **Extra features**: direction changes, longest and mean burst, server to
  client byte ratio, IAT mean and spread, share of packets with payload,
  handshake RTT, how the flow ended (FIN / RST / open), and, because the
  EX2 protocol is not encrypted, the number of JSON requests, responses
  and cache hits per layer seen in the payload. On TLS these last ones are
  0, and the metadata features still apply.

## EX2 system (task 2, Part A)

The client, proxy and server live in [`ex2_system/`](ex2_system/README.md),
with their protocol in [`ex2_system/protocol.md`](ex2_system/protocol.md).

## Tests

```bash
.venv/bin/python -m pytest
```

On Windows:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

The tests cover a missing file, an empty capture, a missing tshark binary,
summary math, the analyzer registry, HTTP matching, five questions
answered from fixture transactions, and the V2 flow analyzer. Two flow
tests read the small captures in `tests/fixtures/` and are skipped when
tshark is missing. No API key is needed.

The EX2 system has its own tests: `cd ex2_system` then `python -m pytest tests`.

## Layout

```
src/core/          models, pyshark loader, AnalyzerBase, registry
src/analyzers/     HTTP matching, V2 flows and features, V3 protocol stub
src/ai/            question context and local answers, optional API client
src/ui/app.py      upload or path, stats, HTTP table, one chart, questions, flows (V2)
docs/              ai_prompts_log.md, task2_report_draft.md
tests/             unit tests; fixtures/ holds three small EX2 captures
ex2_system/        task 2 client, proxy, server, protocol.md, their tests
```

`src/ui/app.py` does not import pyshark. Only `src/core/pcap_loader.py` does.
A new analyzer is a subclass in `src/analyzers/`; the registry discovers it,
so `app.py` stays unchanged.
