#!/usr/bin/env python3

import email.parser
import email.policy
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BIN = ROOT / "bin"
RUNS = ROOT / "runs"
HOST, PORT = "127.0.0.1", int(os.environ.get("GOOPRE_PORT", "8765"))

MODELS = {"claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"}

DISASSEMBLERS = {
    "Ghidra": ("ghidra", True),
    "radare2": ("radare2", True),
    "IDA Pro": ("ida", False),
    "Binary Ninja": ("binja", False),
    "jadx": ("jadx", True),
    "JEB": ("jeb", False),
}

PROFILES = {
    "full-scope": {"file": "profiles/full-scope.md", "budget_usd": 15, "minutes": 45, "tool_calls": 150},
    "brief": {"file": "profiles/brief.md", "budget_usd": 5, "minutes": 15, "tool_calls": 40},
    "network-iocs": {"file": "profiles/network-iocs.md", "budget_usd": 8, "minutes": 30, "tool_calls": 90},
    "ctf-challenge": {"file": "profiles/ctf-challenge.md", "budget_usd": 8, "minutes": 30, "tool_calls": 90},
}
for _k, _p in PROFILES.items():
    _env = os.environ.get("GOOPRE_BUDGET_" + _k.upper().replace("-", "_"))
    if _env:
        _p["budget_usd"] = float(_env)

VM_TOOLS = (
    "goop-exec (runs one shell command on the analysis VM as user goop). On the VM: "
    "Ghidra 12.2 headless (analyzeHeadless), radare2 (r2, rabin2, rafind2), file, strings, "
    "readelf, objdump, xxd, yara, upx, unzip, 7z, jadx, apktool, gdb, strace, "
    "python3 venv at /opt/goop-venv/bin/python with pefile, pyelftools, capstone, lief, "
    "yara-python, z3, angr, androguard, oletools"
)


def vm(cmd, timeout=120, data=None):
    p = subprocess.run([str(BIN / "goop-exec"), cmd], input=data, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode(errors="replace").strip()[-300:] or "goop-exec failed")
    return p.stdout


_manifest = {"t": 0, "items": []}
_uploads = []


def manifest(refresh=False):
    if refresh or time.time() - _manifest["t"] > 60:
        _manifest["items"] = json.loads(vm("cat /samples/manifest.json"))
        _manifest["t"] = time.time()
    return _manifest["items"] + _uploads


def find_sample(path):
    return next((s for s in manifest() if s["path"] == path), None)


def build_system_prompt(sample, disasm_key, atype, run_id):
    guide = (ROOT / "MalwareAnalysis.MD").read_text()
    prof = PROFILES[atype]
    fields = {
        "MODE": sample["mode"],
        "ANALYSIS_TYPE": atype,
        "PROFILE_PATH": prof["file"],
        "SAMPLE_PATH": "/samples/" + sample["path"],
        "SHA256": sample.get("sha256") or "unknown (compute it)",
        "DISASSEMBLER": DISASSEMBLERS[disasm_key][0],
        "TOOL_LIST": VM_TOOLS,
        "MAX_TOKENS": "n/a (dollar budget applies)",
        "MAX_MINUTES": str(prof["minutes"]),
        "MAX_TOOL_CALLS": str(prof["tool_calls"]),
        "SHERLOCK_QUESTIONS": "n/a",
    }
    for k, v in fields.items():
        guide = guide.replace("{{" + k + "}}", v)

    harness = f"""

---

# Harness environment (this run)

- Run id: {run_id}. Hard spending cap: ${prof['budget_usd']} (the run is cut off at the cap, so write your final JSON well before it).
- Your only tool is Bash, and the only command you may run is `goop-exec '<shell command>'`, which runs that command on the analysis VM (goop-vm) as the unprivileged user `goop`. Any other command is refused. Never try to run anything on the local machine.
- goop-vm has no internet access and no DNS. That is intentional. Do not try to reach the network.
- The sample is a password-protected zip at `{fields['SAMPLE_PATH']}` (password: `{sample.get('zip_password', 'infected')}`). /samples is read-only. Extract into your workspace `~/work/{run_id}/` and work there. Archive SHA-256: {sample.get('archive_sha256') or 'unknown'}.
- Disassembler for this run: {disasm_key}. Use it for all disassembly and decompilation. General tools (file, strings, unzip, readelf, python for decoding, yara) are fine. Use a different disassembler or decompiler only if {disasm_key} cannot do the job, and record each such use and the reason in `assumptions`.
- Keep tool output small: pipe through head, grep or wc. Huge outputs waste the budget.
- Every command, including file writes, must be wrapped in a single `goop-exec '...'`: creating a file on the local machine is refused. To write a script on the VM, base64-encode it and decode it in one line, e.g. `goop-exec 'echo <base64> | base64 -d > ~/work/{run_id}/solve.py && /opt/goop-venv/bin/python ~/work/{run_id}/solve.py'`. Do not use multi-line commands or heredocs: lines starting with `#` inside them are refused. If a command is refused, rewrite it this way and retry it once before giving up on that step.
- Ghidra headless example: `goop-exec 'cd ~/work/{run_id} && analyzeHeadless ~/work/{run_id}/gh proj -import <file> -postScript <script.py> -scriptPath ~/work/{run_id} -deleteProject 2>&1 | tail -40'`. Ghidra Python scripts need PyGhidra; Java scripts (.java) work out of the box.
- Before each major step, write one short plain sentence saying what you are about to do. Those sentences are shown live in the GoopRE UI.
"""
    profile = (ROOT / prof["file"]).read_text()
    return guide + harness + "\n\n---\n\n# Attached analysis profile\n\n" + profile


def user_prompt(sample, atype, run_id):
    return (
        f"Analyze the sample at /samples/{sample['path']} on goop-vm using the {atype} profile. "
        f"Work in ~/work/{run_id}/. Follow the GoopRE Analyst Guide and the attached profile. "
        "Your final message must be the single JSON object described in section 8, and nothing else."
    )


class Run:
    def __init__(self, rid):
        self.id = rid
        self.events = []
        self.cond = threading.Condition()
        self.proc = None
        self.done = False
        self.dir = RUNS / rid
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_file = open(self.dir / "events.jsonl", "a")

    def emit(self, event, data):
        with self.cond:
            self.events.append((event, data))
            self.log_file.write(json.dumps({"event": event, "data": data, "t": time.time()}) + "\n")
            self.log_file.flush()
            if event == "done":
                self.done = True
            self.cond.notify_all()

    def log(self, src, text, i=0, o=0):
        self.emit("log", {"src": src, "text": text, "input_tokens": i, "output_tokens": o})


RUNS_BY_ID = {}

TOOL_SRC = [
    (r"analyzeHeadless|ghidra", "ghidra"),
    (r"\br2\b|radare2|rabin2|rafind2|rasm2", "radare2"),
    (r"\bjadx\b", "jadx"),
    (r"apktool|androguard", "android"),
    (r"\byara\b", "yara"),
]


def short(s, n=170):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def tool_label(cmd):
    for pat, name in TOOL_SRC:
        if re.search(pat, cmd):
            return name
    return "vm"


def parse_report(text):
    text = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    cand = m.group(1) if m else text[text.find("{"): text.rfind("}") + 1]
    try:
        obj = json.loads(cand)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    return {
        "verdict": "inconclusive",
        "sections": [{"title": "Overview", "body": "The model's final message was not valid JSON. Raw output:\n\n" + text[:8000]}],
        "findings": [], "iocs": [],
    }


def run_claude(run, req, sample, disasm_key, atype):
    prof = PROFILES[atype]
    sysprompt = build_system_prompt(sample, disasm_key, atype, run.id)
    (run.dir / "system-prompt.md").write_text(sysprompt)
    prompt = user_prompt(sample, atype, run.id)

    cmd = [
        "claude", "-p", prompt,
        "--model", req["model"],
        "--system-prompt", sysprompt,
        "--tools", "Bash",
        "--allowedTools", "Bash(goop-exec:*)",
        "--disallowedTools", "WebFetch", "WebSearch",
        "--permission-mode", "dontAsk",
        "--strict-mcp-config",
        "--setting-sources", "",
        "--no-session-persistence",
        "--output-format", "stream-json", "--verbose",
        "--max-budget-usd", str(prof["budget_usd"]),
    ]
    env = dict(os.environ, PATH=str(BIN) + os.pathsep + os.environ.get("PATH", ""))
    work = run.dir / "cwd"
    work.mkdir(exist_ok=True)

    run.log("harness", f"Sample {sample['path']} ({sample.get('label', '')}) on goop-vm")
    run.log("harness", f"Prompt: MalwareAnalysis.MD + {prof['file']} | model {req['model']} | cap ${prof['budget_usd']}")
    goop_ok = True
    try:
        vm(f"mkdir -p ~/work/{run.id}")
    except Exception as e:
        goop_ok = False
        run.log("error", "Cannot reach the sandbox (start it with sandbox/start.sh): " + short(e))
    if not goop_ok:
        run.emit("done", {"status": "error"})
        return

    run.proc = subprocess.Popen(cmd, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1, start_new_session=True)
    seen_msgs = set()
    counted = {"i": 0, "o": 0}
    final = None
    cost = None
    deadline = time.time() + prof["minutes"] * 60 * 1.5

    def watchdog():
        while run.proc.poll() is None:
            if time.time() > deadline:
                run.log("error", "Wall-clock limit reached; stopping the run")
                os.killpg(run.proc.pid, signal.SIGTERM)
                return
            time.sleep(5)
    threading.Thread(target=watchdog, daemon=True).start()

    for line in run.proc.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        typ = ev.get("type")
        if typ == "system" and ev.get("subtype") == "init":
            run.log("harness", f"Claude Code session started ({ev.get('model', req['model'])}); tools: {', '.join(ev.get('tools', []))}")
        elif typ == "assistant":
            msg = ev.get("message", {})
            i = o = 0
            mid = msg.get("id")
            if mid and mid not in seen_msgs:
                seen_msgs.add(mid)
                u = msg.get("usage", {}) or {}
                i = (u.get("input_tokens") or 0) + (u.get("cache_creation_input_tokens") or 0) + (u.get("cache_read_input_tokens") or 0)
                o = u.get("output_tokens") or 0
                counted["i"] += i
                counted["o"] += o
            for block in msg.get("content", []):
                if block.get("type") == "text" and block.get("text", "").strip():
                    t = block["text"].strip()
                    if t.startswith("{") or t.startswith("```"):
                        run.log("model", "Writing final report (JSON)", i, o)
                    else:
                        run.log("model", short(t, 300), i, o)
                    i = o = 0
                elif block.get("type") == "tool_use":
                    c = (block.get("input") or {}).get("command", "")
                    inner = re.sub(r"^goop-exec\s+", "", c.strip())
                    if len(inner) > 1 and inner[0] in "'\"" and inner[-1] == inner[0]:
                        inner = inner[1:-1]
                    elif inner[:1] in "'\"":
                        inner = inner[1:]
                    run.log(tool_label(c), short(inner), i, o)
                    i = o = 0
            if i or o:
                run.log("harness", "", i, o)
        elif typ == "user":
            for block in (ev.get("message", {}) or {}).get("content", []) or []:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    content = block.get("content")
                    if isinstance(content, list):
                        content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
                    content = str(content or "")
                    lines = content.count("\n") + (1 if content else 0)
                    if block.get("is_error"):
                        run.log("error", "Tool error: " + short(content, 200))
                    else:
                        run.log("vm", f"↳ {lines} line(s): " + short(content.splitlines()[0] if content else "(no output)", 140))
        elif typ == "result":
            final = ev
            cost = ev.get("total_cost_usd")
            u = ev.get("usage") or {}
            ti = (u.get("input_tokens") or 0) + (u.get("cache_creation_input_tokens") or 0) + (u.get("cache_read_input_tokens") or 0)
            to = u.get("output_tokens") or 0
            if ti or to:
                run.log("harness", "", max(ti - counted["i"], 0), max(to - counted["o"], 0))

    run.proc.wait()
    err = run.proc.stderr.read()
    if err.strip():
        (run.dir / "stderr.txt").write_text(err)

    if cost is not None:
        run.emit("cost", {"total_cost_usd": cost})

    if final is None:
        run.log("error", "Claude Code exited without a result" + (": " + short(err, 200) if err.strip() else ""))
        run.emit("done", {"status": "error"})
        return

    sub = final.get("subtype", "")
    if sub != "success":
        run.log("error", f"Run ended: {sub} (budget or turn limit). Reporting whatever the model produced.")
    report = parse_report(final.get("result", ""))
    if sub != "success":
        report["budget_exhausted"] = True
    (run.dir / "report.json").write_text(json.dumps(report, indent=2))
    run.log("harness", f"Run complete in {final.get('duration_ms', 0) / 1000:.0f}s, {final.get('num_turns', '?')} turns, ${cost or 0:.2f}")
    run.emit("report", report)
    run.emit("done", {"status": "ok" if sub == "success" else sub})


class Handler(BaseHTTPRequestHandler):
    server_version = "GoopRE/0.1"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self, limit=210 * 1024 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise ValueError("too large")
        return self.rfile.read(n)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/", "/index.html", "/goopre.html"):
            body = (ROOT / "goopre.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/config":
            self.send_json({"disassemblers": [{"id": k, "available": v[1]} for k, v in DISASSEMBLERS.items()],
                            "budgets": {k: v["budget_usd"] for k, v in PROFILES.items()}})
        elif p == "/samples":
            try:
                items = manifest(refresh=True)
            except Exception as e:
                return self.send_json({"error": "Sandbox not reachable. Run sandbox/start.sh first. (" + str(e)[:200] + ")"}, 502)
            self.send_json([{k: s.get(k) for k in ("path", "label", "category", "mode", "sha256", "archive_sha256")}
                            for s in items])
        else:
            m = re.fullmatch(r"/runs/([0-9a-f]{12})/stream", p)
            if m and m.group(1) in RUNS_BY_ID:
                return self.stream(RUNS_BY_ID[m.group(1)])
            self.send_error(404)

    def stream(self, run):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        i = 0
        try:
            while True:
                with run.cond:
                    while i >= len(run.events) and not run.done:
                        run.cond.wait(15)
                        if i >= len(run.events) and not run.done:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                    batch = run.events[i:]
                    i = len(run.events)
                    finished = run.done
                for ev, data in batch:
                    self.wfile.write(f"event: {ev}\ndata: {json.dumps(data)}\n\n".encode())
                self.wfile.flush()
                if finished and i >= len(run.events):
                    return
        except (BrokenPipeError, ConnectionResetError):
            return

    def do_POST(self):
        p = self.path.split("?")[0]
        try:
            if p == "/runs":
                return self.start_run()
            if p == "/samples":
                return self.upload()
            m = re.fullmatch(r"/runs/([0-9a-f]{12})/cancel", p)
            if m and m.group(1) in RUNS_BY_ID:
                run = RUNS_BY_ID[m.group(1)]
                if run.proc and run.proc.poll() is None:
                    os.killpg(run.proc.pid, signal.SIGTERM)
                    run.log("harness", "Cancelled by analyst")
                return self.send_json({"ok": True})
            self.send_error(404)
        except Exception as e:
            self.send_json({"error": str(e)}, 400)

    def start_run(self):
        req = json.loads(self.read_body(1 << 16))
        if req.get("model") not in MODELS:
            return self.send_json({"error": "This server only runs Claude models: " + ", ".join(sorted(MODELS))}, 400)
        if req.get("analysis_type") not in PROFILES:
            return self.send_json({"error": "unknown analysis type"}, 400)
        d = req.get("disassembler")
        if d not in DISASSEMBLERS or not DISASSEMBLERS[d][1]:
            return self.send_json({"error": f"{d} is not installed on goop-vm"}, 400)
        sample = find_sample(req.get("sample", ""))
        if not sample:
            return self.send_json({"error": "unknown sample"}, 400)
        rid = uuid.uuid4().hex[:12]
        run = Run(rid)
        RUNS_BY_ID[rid] = run
        (run.dir / "request.json").write_text(json.dumps(req, indent=2))
        threading.Thread(target=run_claude, args=(run, req, sample, d, req["analysis_type"]), daemon=True).start()
        self.send_json({"id": rid})

    def upload(self):
        ctype = self.headers.get("Content-Type", "")
        raw = self.read_body()
        msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
            b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
        fields, fdata, fname = {}, None, "upload.bin"
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            if name == "file":
                fdata = part.get_payload(decode=True)
                fname = part.get_filename() or fname
            elif name:
                fields[name] = part.get_content().strip()
        if not fdata:
            return self.send_json({"error": "no file"}, 400)
        mode = fields.get("mode") if fields.get("mode") in ("historical", "ctf", "sherlock") else "historical"
        sha = hashlib.sha256(fdata).hexdigest()
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", fname)[:80]
        rel = f"upload/{sha[:8]}-{safe}.zip"
        vm(f"cd /tmp && rm -rf up-{sha[:8]} && mkdir up-{sha[:8]} && cat > up-{sha[:8]}/{shlex.quote(safe)} && "
           f"cd up-{sha[:8]} && 7z a -pinfected -tzip /samples/{rel} {shlex.quote(safe)} >/dev/null && cd .. && rm -rf up-{sha[:8]}",
           timeout=600, data=fdata)
        entry = {"path": rel, "mode": mode, "category": "Uploaded (this session)", "label": fname,
                 "sha256": sha, "archive_sha256": "", "zip_password": "infected"}
        _uploads.append(entry)
        self.send_json({"path": rel, "sha256": sha})


if __name__ == "__main__":
    RUNS.mkdir(exist_ok=True)
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"GoopRE backend on http://{HOST}:{PORT}/  (runs saved in {RUNS})", flush=True)
    srv.serve_forever()
