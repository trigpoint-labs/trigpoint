# The door's tests

No model is called and nothing is spent: each test starts the door and a scripted model (`scripted_upstream.py`)
on this machine's loopback, on ports the system picks. Each file is a script: run it from the repository's folder,
`python3 tests/NAME.py`; it prints one PASS or FAIL line per check, writes its results to `tests/results_*.json`
(ignored by git) and exits 1 if any check failed. The pass lines in each file's opening note were written before
the code they check.

| File | What it checks |
|---|---|
| `test_core.py` | Tampering while paused, forged lifts, calls on a paused agent, hostile requests, byte fidelity, a tampered log, alerts after the harness dies (`--quick` for fewer trials) |
| `test_v05.py` | Conversation lineage, the Anthropic shape, the brain gate (models allowed, the model that answered, sealed probes), the envelopes (per call, per job, per day) |
| `test_upstream_reach.py` | A request asking the upstream to reach the web, run its own tools or use another model is refused and never forwarded |
| `test_day_ledger.py`, `test_day_ledger_units.py` | The day's spend and calls are counted on every lane, kept across a restart, and held for calls cut short |
| `test_split_mode.py` | Hard limits pause while the sensor only watches |
| `test_sensor_harness_notes.py` | The sensor still sees a harness's repeated failures when the harness adds its own notes to them |
| `test_sensor_latest_exchange.py` | Results are matched to their calls when a harness resends only its latest exchange |
| `test_request_limits.py` | The door's limits per request: refused before anything is written, and the bodies at each limit still forwarded |
| `test_memory_inflight.py`, `test_memory_error_replies.py`, `test_memory_trickle.py`, `test_memory_big_replies.py` | The door's memory and the day's count under large calls in flight, error replies, bodies trickled a byte at a time, and very large replies |
| `test_usage_and_hashing.py` | Result hashing stays bounded on huge or deeply nested results, and a reply with no usage block is still counted, its output estimated |
| `test_calls_and_costs.py` | A count with no cost is priced, a cut reply is charged, contradictory or duplicate fields are refused, and pending calls and seats stay bounded |
| `test_responses.py` | The OpenAI Responses API (stateless subset), read by the official `openai` client (needs `openai`) |
| `test_hardening.py` | Door-wide checks on the Chat Completions and Anthropic routes (needs `openai`) |
| `test_bedrock.py` | Bedrock's Converse API, signed with the agent's door-issued key pair, read by `boto3` (needs `boto3` and `openai`; the Strands checks run when `STRANDS_PY` names a Python with `strands-agents` installed, and are skipped otherwise) |
| `test_outside_review.py` | The outside review of 12 Dec: a refusal for a max output that isn't a number is a row and told to the daemon, a paid reply whose accounting raised still settles the daemon's hold, calls the peer helper couldn't place are told to the daemon, and the wall's start check reads its rules |
| `test_start_and_reports.py` | The door won't start with an empty or unreadable key file, its CLI refuses in one line, its refusals are told to the daemon as kinds and digests, bounded, and Claude Code's calls reach an OpenRouter-style upstream as the README sets it |
| `fuzz.py` | 40,000 mangled bodies and replies per wire shape, and 10,000 hostile requests to a paused door |
| `p10.py` | The delay the door adds, both wire shapes: a p95 of at most 20 ms locally and on a box; on a shared CI runner (`CI` set) it prints its numbers and a note, and fails only past a p95 of 500 ms |
