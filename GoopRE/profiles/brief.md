# Analysis Profile: Brief

This profile is added to the GoopRE Analyst Guide (`MalwareAnalysis.MD`). It sets depth, priorities and report sections only. Every rule in the base guide still applies: operating rules (§1), scope (§2), evidence standards (§3) and output format (§8). Where this profile seems to conflict with them, the base guide wins.

**Valid modes:** `historical`, `sherlock`, `ctf`

---

## Goal

A fast triage verdict an analyst can act on in under a minute: what the sample is, how sure you are, and whether it deserves a full-scope run.

## Depth

- Complete triage (base guide §4, Phase 1).
- Do static analysis only to confirm or rule out the top 2-3 capabilities triage suggests. Don't walk the whole binary.
- Don't write decryptors or unpack custom packers. Note them as an open question instead.
- **Self-imposed budget:** use at most 25% of each budget limit, then write the output. Set `budget_exhausted` to `false` when you stop because of this cap.

## Priorities, in order

1. File type, architecture, hashes, and whether the sample is packed
2. Verdict and confidence
3. The 3-5 most significant capabilities, each with its tier
4. The highest-fidelity IOCs (at most 10)
5. Whether a full-scope run is worth it, and what it should focus on

In `sherlock` mode, answer only the questions that triage-level evidence can settle. Write `unknown` for the rest, with a note on what would answer it.
In `ctf` mode, report the flag format, the input path and the likely check routine. Don't try to solve the challenge.

## Report sections

Set `sections` to these titles, in this order:

1. `Overview`: verdict, file type and a 2-3 sentence summary.
2. `Key capabilities`: at most 5, each with its tier and evidence.
3. `Top indicators`: defanged, with fidelity ratings, at most 10.
4. `Recommended next step`: whether to run Full-Scope or Network and IOCs, and why.

Keep each `body` under about 120 words. Detection rules are optional. Include one only if a high-confidence, low-false-positive rule is obvious.

`phases_completed` is usually `["triage"]`, or `["triage", "static"]` if you confirmed capabilities in code.
