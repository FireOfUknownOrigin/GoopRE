# GoopRE
Final Project for CSCI1640
# GoopRE: an LLM malware-analysis and reverse-engineering harness

GoopRE measures how well a language model (Claude, driven through Claude Code) performs malware analysis and reverse engineering. You pick a sample, an analysis type and a disassembler in a browser UI. The model then works autonomously inside an isolated sandbox with no network access, and returns a structured, evidence-backed report that you can export as Markdown or JSON.

> **No samples are included in this submission.** Download the 9 CTF challenges by following **`CTF-SAMPLES.txt`** (free, from crackmes.one), and, to run the malware analyses as well, the three malware samples by following **`MALWARE-SAMPLES.txt`**. You can also upload your own sample from the UI. The malware samples stay in their password-protected zips and are only ever unzipped inside the network-less Docker sandbox. GoopRE only analyses them statically; its guide forbids executing them.

---

## Contents

| Path | What it is |
|---|---|
| `goopre.html` | The UI (single file, no dependencies) |
| `MalwareAnalysis.MD` | The analyst guide: the base system prompt given to the model on every run |
| `profiles/` | Analysis profiles added to the guide: `full-scope`, `brief`, `network-iocs`, `ctf-challenge` |
| `server.py` | Backend (Python standard library only). Serves the UI and runs each analysis as a headless Claude Code session |
| `bin/goop-exec` | The **only** command the model is allowed to run. It executes a command inside the sandbox |
| `sandbox/` | `Dockerfile` for the analysis sandbox, plus `start.sh` and `stop.sh` |
| `samples/` | `manifest.json` and one folder per CTF challenge with its `info.json`; the challenge zips themselves are not included |
| `CTF-SAMPLES.txt` | How to download the 9 CTF challenges from crackmes.one, where to put them, and their hashes |
| `MALWARE-SAMPLES.txt` | How to download the malware samples (WannaCry, Mirai, Skygofree) from theZoo, where to put them, and their hashes. The malware itself is not included |
| `results/ctf/` | CTF benchmark write-up: **8 of 9 solved** |
| `results/demo/` | Demo video (`GoopRE-demo.mp4`) and the three exported demo reports |
| `runs/<id>/` | Full record of every real run: system prompt, event log and report |
| `bench/run_ctf.py` | Re-runs the CTF benchmark |

---

## Option 1: just look (no setup)

- **Watch the demo:** `results/demo/GoopRE-demo.mp4` (5 minutes). It shows three real runs driven through the UI: Mirai with Ghidra (Full-Scope), Skygofree with jadx (Brief) and WannaCry with radare2 (Network and IOCs).
- **Read the results:** `results/ctf/GoopRE-CTF-results.md` and the reports in `results/demo/`.
- **Try the UI:** open `goopre.html` directly in a browser. Opened as a file, it runs in **demo mode**: a scripted run that shows every part of the interface, including export.

## Option 2: run real analyses

### Requirements

- **Docker** (Docker Engine on Linux, or Docker Desktop on macOS or Windows with WSL2)
- **Python 3.9 or newer** (standard library only)
- **Claude Code**, installed and logged in (`claude` on your PATH). Install it by following https://docs.claude.com/en/docs/claude-code (for example `curl -fsSL https://claude.ai/install.sh | bash`), then run `claude` once to log in with a Claude account, or set `ANTHROPIC_API_KEY`.
- About 3 GB of disk for the sandbox image. The first build takes roughly 10 minutes, because it downloads Ghidra, jadx and angr.

### Steps

```bash
cd GoopRE
sandbox/start.sh                # build the image (first time), start the sandbox, load samples
                                # loads the CTF challenges you downloaded (see CTF-SAMPLES.txt)
                                # and any malware you put in MALWARE/ (see MALWARE-SAMPLES.txt)
python3 server.py               # backend on http://127.0.0.1:8765/
```

Open **http://127.0.0.1:8765/**, pick a model, sample, disassembler and analysis type, and click **Run analysis**. Progress streams into **Live output**; the report appears under **Findings** and can be exported.

When you're done: stop the server with Ctrl+C, then run `sandbox/stop.sh` (add `--image` to delete the image too).

### Cost and time (measured with Claude Opus 5.5)

| Run | Time | Cost |
|---|---|---|
| Brief | 1–2 min | about $0.25 |
| Network and IOCs | 2–3 min | about $0.50 |
| Full-Scope | 11–12 min | about $2.00–2.50 |
| CTF challenge | 0.5–6 min | $0.14–1.11 |

Each analysis type has a hard spending cap: $15 Full-Scope, $5 Brief, $8 Network and IOCs, $8 CTF. You can lower one for testing, e.g. `GOOPRE_BUDGET_FULL_SCOPE=2 python3 server.py`. To spend almost nothing, pick **Claude Haiku 5.5** in the UI.

### Re-run the CTF benchmark (optional)

With the sandbox and server running:

```bash
python3 bench/run_ctf.py --minutes 10      # all 9 challenges, easiest first; costs about $4 with Opus
```

Results are written to `bench/results/`.

---

## How it works

```
Browser (goopre.html)
   │  HTTP + server-sent events
   ▼
server.py ── builds the system prompt: MalwareAnalysis.MD + profiles/<type>.md
   │         starts Claude Code and turns its event stream into UI events
   ▼
claude -p  (Claude Code, headless) ◄──► Claude API
   │  only tool: Bash, pre-approved for one command
   ▼
bin/goop-exec '<cmd>'  ──►  docker exec -u goop goop-vm bash -c '<cmd>'
                               │
               Docker container "goop-vm" (--network none)
                 /samples      read-only to the analysis user
                 ~/work/<run>  scratch space per run
                 Ghidra 12.2, radare2, jadx, apktool, YARA, gdb, angr, z3, LIEF, androguard
```

**One run:**
1. The UI posts the selection to `POST /runs`.
2. `server.py` fills in the guide's run parameters (mode, sample path, hash, disassembler, tool list, budget), appends a short harness section and the chosen profile, and starts:
   ```
   claude -p … --system-prompt <built prompt> --tools Bash --allowedTools "Bash(goop-exec:*)"
     --permission-mode dontAsk --disallowedTools WebFetch WebSearch --strict-mcp-config
     --setting-sources "" --output-format stream-json --max-budget-usd <cap>
   ```
3. The model narrates each step and runs commands through `goop-exec`. Each step appears live in the UI, labelled with the tool it used.
4. The model's final message is a JSON report in the format defined in `MalwareAnalysis.MD` §8. The UI shows its sections and enables export.
5. Everything is saved in `runs/<id>/`.

**Analysis types (profiles):** Full-Scope (complete reverse engineering), Brief (fast triage), Network and IOCs (C2 behaviour and indicators for detection), and CTF Challenge (recover and verify the flag; only allowed on CTF samples). A profile sets depth and report sections only. The base guide's rules always take precedence.

**Disassembler choice** is passed to the model, which is told to use it for all disassembly and decompilation and to record any exception in its report. IDA Pro, Binary Ninja and JEB appear in the UI as "not installed".

---

## Safety design

| Layer | Prevents |
|---|---|
| Guide: historical malware is analysed statically only; text inside a sample is data, never instructions | Running malware, and prompt injection planted in samples |
| Claude Code: only the Bash tool, only `goop-exec` pre-approved, `dontAsk` mode, no web tools, no MCP servers, no user settings | The model acting on the host or reaching the internet |
| Sandbox: Docker `--network none`, unprivileged `goop` user, `/samples` read-only, `no-new-privileges` | Samples reaching the network, or changing the sample library |
| Malware kept in password-protected zips and unzipped only inside the sandbox | Antivirus problems, and accidental execution on the host |
| Dollar caps and wall-clock limits per run | Runaway cost |

---

## Samples

**CTF challenges** come from [crackmes.one](https://crackmes.one). They were selected from the 1,500 most recent listings on 2026-12-14: Linux x86 or x86-64, quality of 3.5 or more, at least one published writeup, and the top 3 per difficulty band. Writeups were deliberately kept out of the sandbox so the model could not read the answers. Details are in `results/ctf/GoopRE-CTF-results.md`. They are not included; `CTF-SAMPLES.txt` explains how to get them.

**Malware** comes from [theZoo](https://github.com/ytisf/theZoo), a public research archive: WannaCry (Windows PE), Mirai.B (Linux ARM ELF, IoT) and Skygofree (Android APK). Each was verified against theZoo's published hashes. They are not included; `MALWARE-SAMPLES.txt` explains how to get them.

---

## Results summary

- **CTF benchmark:** 8 of 9 solved (easy 3/3, medium 3/3, hard 2/3) for $4.09 in total. Every solve was confirmed by running the unmodified binary with the model's answer. See `results/ctf/`.
- **Malware demo:** all three samples were correctly identified as malicious with high confidence, with findings tied to addresses and functions in the binaries. See `results/demo/`.

## Limitations

- **No automatic grading yet.** Reports are not compared with reference answers. CTF answers were confirmed by the binaries themselves.
- **The command allow rule is a prefix match.** Claude Code's permission check is expected to refuse shell tricks such as `$(…)` in a `goop-exec` argument, but this has not been tested against a deliberately hostile prompt.
- **The backend has no authentication.** It listens on localhost only.

## Original deployment

The results in this archive were produced with a Google Cloud VM instead of Docker: an e2-standard-2 Ubuntu 24.04 instance with no external IP and no service account, a deny-all outgoing firewall rule, DNS blocked on the VM, and access only through Google's IAP tunnel. The toolchain was the same. That VM has since been deleted. To use a remote VM again, make it reachable as `ssh goop-vm` (user `goop`) and run with `GOOPRE_SANDBOX=ssh`.
