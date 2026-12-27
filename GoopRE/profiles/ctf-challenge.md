# Analysis Profile: CTF Challenge

This profile is added to the GoopRE Analyst Guide (`MalwareAnalysis.MD`). It sets depth, priorities and report sections only. Every rule in the base guide still applies: operating rules (§1), scope (§2), evidence standards (§3) and output format (§8). Where this profile seems to conflict with them, the base guide wins.

**Valid modes:** `ctf` only

---

## Mode check (do this first)

This profile does **not** grant ctf-mode permissions. Those come only from `MODE: ctf` in the run parameters.

If `MODE` is not `ctf`:
- Do not execute, debug or patch the sample.
- Fall back to the Brief profile's depth and sections. Write a short triage of the sample instead.
- Add `"Analysis type CTF Challenge requested for a <MODE> sample; ran Brief-depth static analysis instead"` to `assumptions`.

## Goal

Recover the flag, verify it, and document a solution path someone else can reproduce. Base guide §6.2 applies in full.

## Approach

1. **Strings first:** look for the flag format (`flag{`, `HTB{`, `CTF{`, or a format named in the challenge), success and failure messages, and hints.
2. **Find the check:** trace from the success or failure strings back to where input is read, transformed and compared.
3. **Classify the transform:** direct compare, XOR or arithmetic, a hash, a custom VM, an anti-debug-gated path, or a crypto primitive.
4. **Pick the cheapest method:**
   - Invert it by hand if the transform is short and reversible.
   - Write a z3 or angr solver if there are many constraints.
   - Patch the binary in the sandbox, such as flipping a jump or NOPing an anti-debug check, if the flag is printed or decrypted after the check.
   - Use dynamic analysis (breakpoint and memory read) if a run or debug tool is in `TOOLS`.
5. **Verify** by running the binary with the recovered input, if a run tool is available. Set `ctf.verified` to `true` only if the binary accepted it.

Spend at most about 15% of the budget on triage before moving to the check routine.

## Limits

- Solvers, patches and keygens target **only** the challenge binary, inside the sandbox.
- If the "challenge" turns out to be real malware rather than a purpose-built puzzle, stop solving. Switch to static analysis and record the reason in `declined`.
- Never guess a flag and present it as found. A flag that looks right but wasn't verified gets `verified: false` and a note in `ctf.method`.

## Report sections

Set `sections` to these titles, in this order:

1. `Overview`: challenge type, platform, and the protections or obfuscation present.
2. `Check routine`: where input enters, the transform, and the comparison, with addresses.
3. `Solution path`: reproducible steps, with the method chosen and why.
4. `Flag`: the flag and how it was verified, or how far you got and the most promising next step.

Fill the `ctf` object in full. Put the solver source in `ctf.solver` if you wrote one. IOCs and detection rules are not needed unless the binary has real malicious behavior.
