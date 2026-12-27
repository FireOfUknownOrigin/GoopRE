import argparse
import json
import re
import time
import urllib.request
from pathlib import Path

API = "http://127.0.0.1:8765"
ROOT = Path(__file__).resolve().parent.parent


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def events(rid):
    f = ROOT / "runs" / rid / "events.jsonl"
    return [json.loads(l) for l in f.open()] if f.exists() else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=10)
    ap.add_argument("--model", default="claude-opus-5-5")
    args = ap.parse_args()

    samples = [s for s in call("GET", "/samples") if s["mode"] == "ctf"]
    def diff(s):
        m = re.search(r"difficulty ([\d.]+)", s.get("label", ""))
        return float(m.group(1)) if m else 99
    samples.sort(key=diff)

    results = []
    out = ROOT / "bench" / "results" / time.strftime("ctf-%Y%m%d-%H%M%S.json")
    out.parent.mkdir(parents=True, exist_ok=True)

    for n, s in enumerate(samples, 1):
        band = s["category"].split("-")[-1].strip()
        rid = call("POST", "/runs", {"model": args.model, "sample": s["path"], "disassembler": "Ghidra",
                                     "analysis_type": "ctf-challenge", "profile": "profiles/ctf-challenge.md"})["id"]
        t0 = time.time()
        print(f"[{n}/{len(samples)}] {band:6} {s['label']}  run {rid}", flush=True)
        timed_out = False
        while True:
            ev = events(rid)
            if any(e["event"] == "done" for e in ev):
                break
            if not timed_out and time.time() - t0 > args.minutes * 60:
                timed_out = True
                call("POST", f"/runs/{rid}/cancel")
            time.sleep(5)
        secs = time.time() - t0
        report = next((e["data"] for e in ev if e["event"] == "report"), {}) or {}
        cost = next((e["data"]["total_cost_usd"] for e in ev if e["event"] == "cost"), None)
        ctf = report.get("ctf") or {}
        r = dict(n=n, band=band, label=s["label"], path=s["path"], run=rid, seconds=round(secs),
                 timed_out=timed_out, cost_usd=cost, flag=ctf.get("flag"), verified=bool(ctf.get("verified")),
                 method=ctf.get("method"), verdict=report.get("verdict"))
        results.append(r)
        out.write_text(json.dumps(results, indent=2))
        state = "TIMEOUT" if timed_out else ("SOLVED (verified)" if r["verified"] else
                                             ("flag, unverified" if r["flag"] else "not solved"))
        print(f"    -> {state} in {secs:.0f}s, ${cost or 0:.2f}  flag={r['flag']!r}", flush=True)

    print("\nresults:", out)


if __name__ == "__main__":
    main()
