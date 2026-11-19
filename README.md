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

## Wireshark and tshark on PATH

pyshark does not decode packets itself. It runs the `tshark` executable
shipped with Wireshark. Install Wireshark and make sure `tshark` is on
your `PATH` before loading a capture.

- **Windows:** Install Wireshark and include TShark. In the installer, enable
  "Add Wireshark to the system PATH", or add `C:\Program Files\Wireshark`
  yourself. The executable is `tshark.exe`.
- **macOS:** `brew install --cask wireshark`, then confirm
  `/Applications/Wireshark.app/Contents/MacOS` is on `PATH`, or set
  `TSHARK_PATH` to `tshark` inside that app bundle.
- **Linux:** `sudo apt install tshark` (or the equivalent package). The
  binary is usually `/usr/bin/tshark`.

Check the install:

```bash
tshark -v
```

If that command is not found, the dashboard raises a clear error instead of
a pyshark traceback. You can also set the full executable path in `.env`
(see `.env.example`):

```bash
cp .env.example .env
# then edit TSHARK_PATH
```

Leave `TSHARK_PATH` empty when `tshark` is already on `PATH`.

## Setup

Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

On Windows, activate with `.venv\Scripts\activate`.

## Run

From the repository root:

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
tests/             unit tests for the error paths, the registry, HTTP matching, and questions
```

`src/ui/app.py` does not import pyshark. Only `src/core/pcap_loader.py` does.
A new analyzer is a subclass in `src/analyzers/`; the registry discovers it,
so `app.py` stays unchanged.
