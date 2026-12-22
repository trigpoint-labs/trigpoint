# The example sealed-run disc

SPDX-License-Identifier: CC-BY-4.0

`example-sealed-run.disc` is the record of a made-up sealed run: two setups of the example agent (the book group's
helper in `examples/agent/`), an older one (`setup-a`: example-harness 0.1 with example-model 1) and a newer one
(`setup-b`: example-harness 0.2 with example-model 2), compared on three tasks under a plan sealed the day before.
No agent ran: every fingerprint stands for a thing that does not exist, and the beacon the tasks were assigned from
is made up too. No real person, company, product or project is named in it. This folder is in the checkout only:
installing with pip does not copy it. It is built by `tools/make_example_sealed_run.py`, which writes the same bytes
every time:

```sh
python3 tools/make_example_sealed_run.py       # rewrites the three files below
```

Run it from the checkout's root. It takes one optional argument, a folder to write the three files into
instead (made if it is not there), for example `python3 tools/make_example_sealed_run.py /tmp/example-sealed-run` to compare the bytes
with these; `--help` prints its usage, and any other argument that starts with `-` is refused (exit 2). It replaces
the three files each time.

| file | what it is |
|---|---|
| `example-sealed-run.disc` | the export |
| `owner.vkey` | the owner's root key, as a verifier key, for `trigpoint-verify --owner`: the key that approved the disc's first roles statement |
| `observer.vkey` | the observer's cosignature key, for `trigpoint-verify --witness` |

No private key is shipped. **But the keys are example keys:** each is made from a string printed in the script, so
anyone can sign with them. The example shows how a sealed-run disc is checked. It shows nothing about who wrote it.
Never use these keys for a real disc.

What it holds (SPEC.md section 18.2):

- **the sealed plan:** `sealed-run/plan.commit.json`, the commitment published the day before the start, and
  `sealed-run/plan.sealed.json`, the plan and its salt: three task assignments, 30 hidden tests, the budgets and
  tools, the penalties and the scoring;
- **intake:** `sealed-run/intake/setup-a.json` and `setup-b.json`, each setup's harness and model fingerprints;
- **the envelopes:** `sealed-run/open.json` (signed by the operator, the observer and both setups) and
  `sealed-run/close.json` (the operator and the observer), naming the digests of the other documents;
- **the record:** 23 events: the start, a `setup` event per candidate, then for each task its start, steps, meters
  and end, one `penalty` event (a minor one for `setup-a`), and the end. Three checkpoint statements, after the
  first two tasks and at the last event, each with a checkpoint of the record signed by the operator's key (the log
  key) and cosigned by the observer;
- **the result sheet:** `sealed-run/result-sheet.json`: 21 and 28 hidden tests passed, 20 and 28 points, `setup-b`
  ahead by 8 with an interval of 4 to 13, so the decision is on points. The checker recomputes all of it;
- **the lock:** five rows: the roles statement (the owner's key, its one owner and approver; the operator's key, the
  log key), then the paper, the caps, the reflection slot and the `sealed_run` block that names the run signers, each
  a change the owner key approved. The operator's key, as the log key, signs the manifest and the checkpoints and
  approves nothing. The run signers and their statements are the run's own, as before.

What `trigpoint-verify` says about it:

| command | result |
|---|---|
| `trigpoint-verify example-sealed-run.disc` | *unanchored*: you pinned nothing, so every key came from the disc |
| `... --owner owner.vkey` | *consistent-unwitnessed*: its first roles statement was approved by the root key you pinned, which binds the log key |
| `... --witness observer.vkey` | *unanchored*, with the record log *witnessed*: the observer cosigned it at three sizes, at three times; the lock log is not cosigned |

Each result exits 0. What each result does not show is in the repository's [README](../../README.md), under "What
this does NOT show".
