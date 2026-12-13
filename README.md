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

## Status

Phase 1 complete: probe, score, spoof, verify. Verified on a real Windows host
(8/12 after spoofing, from a 6/12 baseline).

Not yet done:

- Sandbox comparison mode (`report --baseline`) for A/B testing environments
- YARA rules for detecting environment-aware binaries by their probe pattern
- The 214-step cumulative-installation graph from the paper, reproduced

## License

MIT
