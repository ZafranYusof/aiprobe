# aiprobe

Detect AI-environment artifacts that expose malware-analysis sandboxes.

An unprivileged probe can tell whether it is running on a real developer
workstation or inside a sterile analysis sandbox by asking one question: *does
this machine look like someone actually uses AI tools here?*

## Why this exists

Sandbox evasion has generations. First came virtualization artifacts (CPUID,
registry, MAC prefixes). Then timing discrepancies, then wear-and-tear realism.
Each generation eventually got a tool — `pafish` in 2011, `al-khaser` in 2015.

The newest surface has no tool. A 2026 measurement study
([arXiv:2607.14434](https://arxiv.org/abs/2607.14434)) extracted 450 artifacts
from 284 open-source AI projects and probed them across seven commercial and
open-source sandbox backends plus three AI-capable reference hosts. Twelve
artifacts appeared on **every** reference host and on **none** of the sandboxes:

| Category | Artifact | Source tool |
| --- | --- | --- |
| AI IDE config | `~/.cursor` | Cursor AI |
| AI IDE config | `~/.claude` | Claude Code |
| AI IDE config | `~/.copilot` | GitHub Copilot |
| AI IDE config | `~/.gemini` | Gemini CLI |
| ML cache | `~/.cache/huggingface` | HuggingFace Hub |
| LLM data | `~/.ollama` | Ollama |
| Python env | `~/.conda` | Anaconda |
| Notebooks | `~/.jupyter` | Jupyter |
| GPU runtime | `CUDA_PATH` dir | NVIDIA CUDA |
| API key | `OPENAI_API_KEY` | OpenAI SDK |
| Local LLM | port `11434` | Ollama server |
| Notebooks | port `8888` | Jupyter server |

Traditional VM-detection baselines fired at 1.9–7.6% with no reliable
host-versus-sandbox separation. These twelve separated the two populations
perfectly.

The check costs an unprivileged process almost nothing: `PathFileExistsW`,
`GetEnvironmentVariableW`, and a `connect()` to localhost. Yet it breaks
detection on CAPEv2, ANY.RUN, Cuckoo, Hybrid Analysis, Kaspersky, Triage, and
VirusTotal alike.

`aiprobe` implements that check as a single portable binary, and adds the
missing half: **spoofing**, so you can verify the gap yourself instead of
trusting a paper.

## Usage

```
aiprobe scan                    probe this host, score it
aiprobe scan --json             machine-readable output
aiprobe scan --verbose          also check the extended surface
aiprobe spoof                   create missing Class C directories
aiprobe spoof --full            wider surface
aiprobe verify                  scan, spoof, rescan, report the delta
aiprobe baseline <file>         snapshot artifacts present right now
aiprobe report <file>           diff current host against a baseline
aiprobe rules                   emit YARA rules for probe patterns
aiprobe profiles                list fixture profiles
aiprobe check <profile>         assert a profile (exit 1 on failure)
aiprobe trace <file> "<label>"  record a scan step in a cumulative trace
aiprobe trace <file>            plot the trace
aiprobe trace <file> --csv      export the trace as CSV
aiprobe list                    dump the artifact catalogue
```

Example against a real developer machine:

```
$ aiprobe scan
  [+] .cursor                    C:\Users\dev\.cursor
  [+] .claude                    C:\Users\dev\.claude
  [+] .copilot                   C:\Users\dev\.copilot
  [+] .gemini                    C:\Users\dev\.gemini
  [+] .cache/huggingface         C:\Users\dev\.cache\huggingface
  [+] .ollama                    C:\Users\dev\.ollama
  [-] .conda                     missing
  [-] .jupyter                   missing
  [-] CUDA_PATH                  missing
  [-] OPENAI_API_KEY             missing
  [-] 11434                      missing
  [-] 8888                       missing

AIprint score: 6/12  (50%)
Verdict: partial: plausible, but a full scan still stands out
```

And the spoof path:

```
$ aiprobe verify
Before spoof: 6/12 Class C
Created 2 artifacts
After spoof:  8/12 Class C  (+2)
AIprint score: 66.7%
```

## Design

**Dependency-free.** No serde, no tokio, no openssl. `cargo build --release`
works offline and produces one binary. Evasion tooling gets run in weird places;
a tool that needs a package manager is a tool that does not get run.

**Never reads secrets.** Environment variables are checked for presence only.
The output shows a variable is set and how many bytes it holds — never the
value. Safe to paste scan output into an issue.

**Unprivileged.** No admin, no driver, no service. Directory existence, env var
lookup, a socket connect with a 120 ms timeout, a `site-packages` listing.

**Scoring is deliberate.** The score counts Class C hits out of twelve, because
those twelve are the empirically discriminating set. The extended surface
(15 more directories, 25 env vars, 13 ports, 20 Python packages) is available
under `--verbose` but never inflates the headline number — a machine with
`numpy` installed is not an AI workstation.

## What spoofing cannot fix

`spoof` creates directories. It cannot:

- **Start a listener.** If your sandbox kills Ollama, port 11434 stays closed.
  Reporting that honestly beats faking it.
- **Mutate the parent environment.** A child process cannot set an env var in
  its parent. `spoof` prints the line to add instead of pretending.
- **Install Python packages.** Presence of `torch` in `site-packages` needs
  `torch` actually installed. `spoof --full` only reports what is missing.

This asymmetry is the paper's own finding: reproducing a convincing AI software
environment is substantially more expensive than detecting shallow spoofing.
`aiprobe` makes the cost visible.

## Sandbox comparison

Baselines are tab-separated so ordinary `diff` and `grep` work on them.

```
$ aiprobe baseline before.txt          # after installing your AI toolchain
$ aiprobe report before.txt            # later, or inside a sandbox
Baseline artifacts: 15
Current artifacts:  13

REGRESSED (2 present before, gone now):
  [-] py-env-conda                 .conda
  [-] nb-jupyter-dir               .jupyter

Drift: -2 / +0
```

This is the A/B test the paper ran manually: snapshot a real host, snapshot the
sandbox, and the difference is the detection surface you are missing.

## Detection rules

`aiprobe rules` emits 12 YARA rules matching the strings a probing binary must
embed to look for each artifact — both ASCII and UTF-16LE, since MSVC compiles
`PathFileExistsW` calls with wide literals. They match on probe *pattern*, not
behaviour, so they work on packed samples.

Verified against `yara` 4.x: all 12 rules compile, and all 12 match
`aiprobe.exe` itself, which necessarily embeds every string.

Expect false positives on generic paths (`.conda`, port numbers). Treat a match
as a signal to look closer, not a verdict.

## Cumulative tracing

The paper's causal experiment installed AI tooling across 214 cumulative steps
and watched detection climb from 0.6% to 17.8%, while the traditional VM
baseline stayed flat. That curve is the strongest evidence in the study, and it
is also the easiest thing to reproduce badly — a single before/after reading
tells you nothing about whether detection grew monotonically or jumped once.

`aiprobe trace` records each scan as a row so the shape of accumulation is
visible:

```
$ aiprobe trace run.tsv "clean baseline"
Step 1: 6/12 (50.0%) — clean baseline
$ aiprobe trace run.tsv
   #  found   score  curve                     step
----------------------------------------------------------------
   1      6   50.0%  ████████████············  clean baseline
   2      8   66.7%  ████████████████········  after AI IDEs installed +2
   3      8   66.7%  ████████████████········  after conda/jupyter created
   4      7   58.3%  ██████████████··········  sandbox reset: .conda gone -1
----------------------------------------------------------------
4 steps: 50.0% → 58.3% (Δ+8.3 points)
```

Each step is a full fresh scan, never a delta, so a drop means an artifact
genuinely disappeared. That matters: it distinguishes "this sandbox was never
set up" from "this sandbox was reset between runs", which look identical in a
single scan but demand different fixes.

`--csv` exports for plotting.

```
$ aiprobe spoof                  # Class C directories
$ aiprobe spoof --dry-run        # show the plan, touch nothing
$ aiprobe spoof --full           # + extended dirs, requirements, service script
```

`spoof` never lies about what it cannot do. A child process cannot set its
parent's environment, bind a port, or install a package, so those become
concrete next steps instead:

- env vars → printed, and written to `./aiprobe-env.sh`
- missing packages → `./aiprobe-requirements.txt` for `pip install -r`
- port artifacts → `./aiprobe-services.sh` with the real command per port

Faking a port would pass `aiprobe scan` while still failing any sample that
actually calls `connect()`.

## Fixture assertions

A score is a number; a profile is a decision. `check` turns the scan into
pass/fail against a named intention, with exit code 0/1/2 so it drops straight
into a CI step or a sandbox build script.

```
$ aiprobe check ml-researcher
  [+] .claude
  [+] .cache/huggingface
  [-] CUDA_PATH
  [-] 8888

4/6 satisfied
FAIL — missing: gpu-cuda-path, nb-port-jupyter
```

Three profiles ship: `minimal-ai` (4 artifacts, stops a shallow scan standing
out), `ai-workstation` (10, ordinary developer box), `ml-researcher` (6, GPU box).
Profiles are hand-written on purpose — a profile generated from one machine just
encodes that machine's accidents.

## Sample analysis

`scan` describes the box you are on. `sample` describes a binary — does it look
for the AI surface? A sample that does is environment-aware and may stay
dormant inside a sandbox.

```
$ aiprobe sample aiprobe.exe
  [path] .cursor                    (ai-ide-cursor, ascii)
  [env]  OPENAI_API_KEY             (api-openai-key, ascii)
10 probe(s): 8 paths, 2 env
Verdict: strong: consistent with a deliberate AI-surface probe
```

Matching covers ASCII and UTF-16LE separately and reports which fired. A match
found only as UTF-16 is the normal MSVC build of a `W`-API call, so a pure
ASCII grep would miss the common case entirely.

Exit code is 1 when two or more artifacts match, so it works as a triage gate.

`sample` prints the container format when it recognises one (PE, ELF, Mach-O),
so a Linux or macOS build can be triaged from a Windows box.

This is deliberately not a YARA engine — `rules` covers the reusable case. The
value here is a verdict per file, which a rule file does not give you.

## Manifests

`check` also takes a `.toml` path, so a new case does not need a rebuild:

```
name = my-sandbox
description = the box our malware team runs
require = ai-ide-cursor
require = ml-cache-hf
```

```bash
aiprobe check my-sandbox.toml
```

Line-oriented on purpose — a parser that fits on a screen beats a dependency.
Unknown keys and unknown artifact ids are errors, not silence: a typo in
`require` would otherwise produce a manifest that passes everything.

## Two-machine comparison

```bash
aiprobe baseline sb-a.tsv
aiprobe baseline sb-b.tsv     # on the other box
aiprobe compare sb-a.tsv sb-b.tsv
```

Reports the shared count, names the weaker host, and lists what is only on each
side. Answers "which of these two is worse" without scanning both again.

## Platform support

Built and exercised on both Windows and Linux x86-64.

On Linux the probes use `$HOME`, `XDG_CACHE_HOME`, `APPDATA`, `LOCALAPPDATA`,
`VIRTUAL_ENV` and `CONDA_PREFIX`, and fall back to scanning `lib/python*/site-packages`
for packages. The 12 Class C checks behave identically on both platforms; a Linux
host scored 5/12 with a synthetic AI toolchain and 8/12 after `spoof`.

One portability note worth recording: Rust ignores `SIGPIPE`, so piping output
into `head` used to abort with `failed printing to stdout: Broken pipe`. `main`
now restores the default `SIGPIPE` disposition on Unix, which is what every
other CLI tool does.

## Status

Phase 1: probe, score, spoof, verify. Verified on a real Windows host (8/12
after spoofing, from a 6/12 baseline).

Phase 2: baseline drift reporting, YARA generation. Both exercised end to end;
all 12 generated rules compile under `yara` 4.x and match `aiprobe.exe` itself.

Phase 3: cumulative trace recording and plotting, reproducing the paper's
measurement loop locally.

Phase 4: fixture profiles and `check` assertions with CI-friendly exit codes.

Phase 5: `spoof --full` emits a requirements file and service script instead of
leaving packages and ports silently unhandled; `--dry-run` previews the plan.

Phase 6: `sample` inverts the tool — check a binary for AI-surface probes,
ASCII and UTF-16 separately, with a triage exit code.

Phase 7: `compare` two hosts, `check` from a `.toml` manifest, and format
detection in `sample` so cross-platform binaries can be triaged from anywhere.

Not yet done:

- macOS (untested — the Unix path is exercised, but nothing Apple-specific)
- Emitting rules for the extended surface, not just Class C
- Publishing a real 214-step trace against this machine's install history

## License

MIT
