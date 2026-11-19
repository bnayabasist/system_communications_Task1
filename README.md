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

## Install and run

Python 3.11 or newer. From the repository root, this is enough to start
the app. An API key is not required.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

On Windows, activate with `.venv\Scripts\activate`.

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

```bash
streamlit run src/ui/app.py
```

Upload a `.pcap`, `.pcapng`, or `.cap` file, or type a path and press
**Load capture**. The page then shows the capture stats, the HTTP
transaction table, and one chart. Pick a row in **Select a transaction**
to see its fields. A red bar, and the flag `HTTP error`, means status 400
or higher. `uncertain match` means the request had no response.

Under **Question**, type a question and press **Ask**. The answer, the
evidence frames, and a confidence score use the transactions on the page.
**Use the API** is off by default. It calls the optional client only when
`OPENAI_API_KEY` is set in `.env`. With no key, Ask stays local.

## Tests

```bash
pytest
```

The tests cover a missing file, an empty capture, a missing tshark binary,
summary math, the analyzer registry, HTTP matching, and five questions
answered from fixture transactions. They do not need a real PCAP or an API key.

## Layout

```
src/core/          models, pyshark loader, AnalyzerBase, registry
src/analyzers/     HTTP matching, V2 flow stub, V3 protocol stub
src/ai/            question context and local answers, optional API client
src/ui/app.py      upload or path, stats, HTTP table, one chart, questions
docs/              ai_prompts_log.md: stub rules and the five fixture answers
tests/             unit tests for the error paths, the registry, HTTP matching, and questions
```

`src/ui/app.py` does not import pyshark. Only `src/core/pcap_loader.py` does.
A new analyzer is a subclass in `src/analyzers/`; the registry discovers it,
so `app.py` stays unchanged.
