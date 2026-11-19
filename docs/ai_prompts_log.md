# AI prompt log

The question box answers from the JSON built in `src/ai/context_builder.py`:
the capture summary, the HTTP transactions on screen, and the analyzer
evidence. The capture path and the raw bytes are not in that dict.

The default answerer is the stub in `src/ai/qa_service.py`. It does not
read `OPENAI_API_KEY`. The system prompt below is sent only when **Use the
API** is checked and the key is set. Tests use the stub.

## System prompt

Sent as the system message, with `temperature` 0 and a JSON object reply.
The user message is the question, the selected request frame (or null),
and the context. Nothing else.

> Answer the question using only the JSON context. The context is a capture summary, HTTP transactions, and evidence frames. No capture file is available. If the context does not support the question, say so and use an empty evidence_frames list. Never invent a frame number. Reply with a JSON object with keys text, evidence_frames, and confidence. confidence is a number from 0 to 1.

If the model names a frame that is not in the context, the whole reply is
dropped. The page then shows no frames and confidence 0. A failed call does
the same: "The API call failed. No frame was taken from it."

## Stub rules

Every answer is text, evidence frame numbers, and a confidence from 0 to 1.
If the context cannot support the question, the text says so, the frame
list is empty, and the confidence is 0. A frame we were not given is not
cited, including a frame number the question itself typed.

The stub picks one rule from the question text, in this order:

1. `slowest` — slowest measured request.
2. `status` — status code of the transaction the question names.
3. `how many` or `number of requests` — how many requests went to one host.
4. `method` or `uri` — method and URI of one frame. This is checked before
   the stream rule, because both kinds of question can start with "what".
5. `what happened`, `stream`, or `selected` — what happened on that socket.
6. Anything else — the context does not support the question.

A transaction is named by a frame number (`frame 13` or `frame #13`), else
by a URI such as `/v1`, else by the row selected on the page. `/` by itself
is the site root and counts as a URI, including in `for /?`. One match is
required. Two matches, or none, is a refusal with no frames.

Other rules the stub actually applies:

- Host compare is exact after lowercasing. `example.com` does not count
  `api.example.com`.
- A response frame does not repeat the request line. Method and URI still
  come from the transaction that owns that frame.
- A stream is the client and server addresses on the transaction. The
  answer covers every transaction on that same 4-tuple. Confidence is the
  lowest confidence on those rows, because the paragraph is one claim.
- A request count cites the request frames only. The count itself is sure
  given the rows we have, so its confidence stays 1.

## The miss: slowest request

The first version treated a missing `response_time_ms` as infinite. On the
fixture below, the unanswered `POST /hang` (frame 9) then beat `GET /get`,
which really took 500 ms. Frame 9 was reported as the slowest request.

The fix: a missing time is not a measurement, so it does not compete. Only
transactions with a `response_time_ms` are ranked. If none were measured,
the stub says the context does not support the question and cites no
frames. When several share the winning time, the earliest request frame
is the one named, and the confidence drops to 0.5.

## Five fixture questions

The fixture is built in `tests/test_ai_qa.py` from `PacketRecord` objects.
No capture file.

| Frame | What it is |
| --- | --- |
| 4 | `GET example.com /get` from `10.0.0.1:50000` to `10.0.0.2:80` |
| 7 | status 200 for frame 4, 500 ms later |
| 9 | `POST example.com /hang` on the same socket, no response |
| 12 | `GET api.example.com /v1` from `10.0.0.1:50001` to `10.0.0.2:80` |
| 13 | status 404 for frame 12, 250 ms later |

1. **Which request was the slowest?**
   `The slowest request is GET /get to example.com, 500.000 ms.`
   Frames 4, 7. Confidence 1.0.
   Frame 9 is not evidence. That is the miss above.

2. **What status code was returned for /v1?**
   `GET /v1 to api.example.com returned status 404.`
   Frames 12, 13. Confidence 1.0.
   The 200 on frame 7 belongs to a different transaction, so it is not used.

3. **How many requests were sent to host example.com?**
   `2 requests to example.com.`
   Frames 4, 9. Confidence 1.0.
   The request to `api.example.com` (frame 12) is not counted.

4. **What happened on the selected stream?**
   The selected request frame is 4.
   `On 10.0.0.1:50000 -> 10.0.0.2:80: GET /get returned 200 in 500.000 ms (request frame 4, response frame 7). POST /hang has no matched response (frame 9).`
   Frames 4, 7, 9. Confidence 0.5, because `/hang` was never matched.
   Frames 12 and 13 are the other socket.

5. **What are the method and URI of frame 13?**
   `Frame 13 is GET /v1.`
   Frames 12, 13. Confidence 1.0.
   Frame 13 is the response. The method and URI are taken from the request
   on the same transaction.
