# aiprobe

**Malware that checks whether it is in a sandbox now has to check whether the
sandbox is a workstation. `aiprobe` measures and closes that gap.**

```
$ aiprobe scan
AIprint score: 8/12  (67%)
Verdict: convincing: matches a real AI workstation
```

---

## The gap, measured

Class C artifacts present at each step on a bare home directory, recorded with
`aiprobe trace` and rendered straight from that TSV
([reproduce](docs/data/spoof-curve.tsv)):

<img src="docs/evidence/spoof-curve.svg" alt="Spoof curve: 0/12 rising to 9/12 over three actions" width="760">

One `spoof` takes a bare box from 0 to 8 of 12 in a single action; the rest come
from seeding install-shaped trees and exporting the two environment variables.
Nothing here is hand-drawn — the renderer reads the TSV.

## False positives, with a control group

`sample` on binaries that have nothing to do with AI, next to a build of
`aiprobe` itself which embeds all twelve probes
([data](docs/data/sample-hits.txt)):

<img src="docs/evidence/sample-hits.svg" alt="Bar chart: aiprobe 10 hits, Code.exe 1, notepad and calc 0" width="700">

`notepad.exe` and `calc.exe` score zero, so the detector is not simply matching
common Windows strings. VS Code scoring 1 — a single `.cursor` path — is the
honest result, not a tuned one.

---

## What it is

A 2026 study of 284 public projects found 450 environment artifacts, of which
twelve appear on essentially every AI workstation and on none of seven common
malware sandboxes ([arXiv:2607.14434](https://arxiv.org/abs/2607.14434)). A
loader can branch on any of them. `aiprobe` scores a host against those twelve,
spoofs the missing ones, and inverts the same logic to tell you whether a given
binary probes for them.

No dependencies. One static binary. Nothing is executed while scanning.

## Comparing two sandboxes

Which of two boxes is further from inconspicuous? `compare` diffs their
baselines and names the weaker one instead of making you eyeball two numbers:

<img src="docs/evidence/compare.svg" alt="compare output naming sandbox B as the weaker host" width="640">

---

## What it does

| Command | |
|---|---|
| `scan` | probe this host, score it out of 12 (`--json`, `-v` for the wider surface) |
| `spoof` | create the missing Class C artifacts (`--dry-run` previews) |
| `verify` | scan, spoof, rescan, report the delta |
| `baseline` / `report` | snapshot a host and diff drift later |
| `compare` | diff two baselines, name the weaker host |
| `sample` | does this binary probe the AI surface? |
| `string` | the same check on a command line |
| `check` | assert a profile or `.toml` manifest, exit 1 on failure |
| `trace` | record a cumulative trace, plot it, export CSV |
| `rules` | emit YARA candidates for the probe patterns |

## Why the scoring is twelve and not 450

The study catalogues 450 artifacts across three classes. Class A is on nearly
every developer box, Class B on every Windows machine — neither separates an AI
workstation from a sandbox. Only the twelve Class C artifacts do. Scanning all
450 would make a plain laptop look equipped, so `scan --verbose` lists the wider
surface and the score stays Class C.

## Why spoofing does not fake ports

A child process cannot set its parent's environment, bind a port, or install a
package. Rather than mark those "done" and fool the next scan, `spoof --full`
writes the concrete next steps:

- `aiprobe-env.sh` — the exports to run
- `aiprobe-requirements.txt` — for `pip install -r`
- `aiprobe-services.sh` — real `ollama serve`, `jupyter lab` invocations

Faking a port passes a scan while still failing any sample that calls
`connect()`. This tool does not do that.

## Saying what a box is meant to be

`check` turns the score into a decision. Three profiles ship, and a `.toml`
manifest covers anything else without a rebuild:

```
name = malware-team-sandbox
require = ai-ide-cursor
require = ml-cache-hf
```

```bash
aiprobe check malware-team-sandbox.toml   # exit 0 pass, 1 fail, 2 bad manifest
```

Unknown keys and unknown artifact ids are errors, so a typo cannot quietly
produce a manifest that passes everything.

## Verified where

- Windows x86-64 — full command set
- Linux x86-64 (musl, static) — full command set, built inside WSL
- All twelve YARA rules compile under YARA 4.x and match on `aiprobe` itself

Every earlier subcommand is re-run before each commit on both platforms; the
exit codes are checked, not just the output.

## Build

```bash
git clone https://github.com/ZafranYusof/aiprobe && cd aiprobe
cargo build --release
./target/release/aiprobe scan
```

## Limits, stated plainly

- macOS is untested. The Unix path runs, but no Apple-specific check exists, so
  a macOS host is scored as a Linux one.
- The twelve artifacts are from one study. If a vendor rotates a path, the score
  drifts — `baseline` and `report` exist precisely to catch that.
- `sample` is a string matcher, not an emulator. A packed or encrypted sample
  will look clean until it unpacks.
- Two matches is a thin bar for a verdict. Use `sample` for triage, run the
  binary for anything that matters.

## Reference

> AIprint — environment artifacts of AI-assisted development machines.
> [arXiv:2607.14434](https://arxiv.org/abs/2607.14434).

MIT.
