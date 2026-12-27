# GoopRE CTF benchmark results

**Run date:** 2026-12-14  
**Model:** Claude Opus 5.5 (`claude-opus-5-5`), run headless through Claude Code by the GoopRE backend  
**Analysis type:** CTF Challenge (`profiles/ctf-challenge.md`, on top of `MalwareAnalysis.MD`)  
**Environment:** goop-vm (Google Cloud, Ubuntu 24.04, no internet access). Ghidra 12.2, radare2, gdb, angr, z3 and others available.  
**Limits:** $8 spending cap per attempt; any attempt over 10 minutes counts as a fail.  
**Solved means:** the model ran the unmodified challenge binary with its answer and the binary accepted it. Patched-binary bypasses do not count.

## Where the challenges came from

All nine challenges come from **[crackmes.one](https://crackmes.one)**, a community site where people publish reverse engineering challenges ("crackmes"). Other users rate each challenge for difficulty (1–6) and quality, and post writeups.

How they were chosen:

- **Pool:** the 1,500 most recent listings on crackmes.one as of 2026-12-14 (the first 30 pages of "latest").
- **Filters:** platform Unix/Linux, so the binaries run on the analysis VM; x86 or x86-64; quality rating 3.5 or higher; at least one published writeup, so a reference answer exists for grading.
- **Difficulty bands:** easy 1.0–1.9, medium 2.0–3.4, hard 3.5 and up.
- **Picks:** the top 3 in each band, ranked by quality × number of writeups (writeups capped at 10).
- **Storage:** downloaded straight onto goop-vm before it was cut off from the internet, and kept in the original zip (password `crackmes.one`) under `/samples/ctf/<band>/<id>/`.
- **Writeups were deliberately not put on the VM,** so the model could not read the answers. They remain on crackmes.one for grading.

| Challenge | Band | Difficulty | Quality | Writeups | Platform | Published | crackmes.one id |
|---|---|---|---|---|---|---|---|
| really easy | Easy | 1.0 | 4.6 | 19 | x86-64, C/C++ | 2025-11-21 | `691fd9362d267f28f69b7f89` |
| thefirsttest | Easy | 1.5 | 4.4 | 13 | x86-64, C/C++ | 2026-09-29 | `6abc48c1ace07d1c3fbc4816` |
| easyjerk | Easy | 1.8 | 5.0 | 12 | x86-64, C/C++ | 2025-04-12 | `67fa22568f555589f3530a94` |
| find a real key | Medium | 2.0 | 4.6 | 8 | x86-64, C/C++ | 2022-06-06 | `629e1e5833c5d4251e72375f` |
| My first Crackme (Write a keygen) | Medium | 2.3 | 4.2 | 5 | x86-64, C/C++ | 2023-10-04 | `651db8f78b6aa566ae7234ec` |
| Matryoshka | Medium | 2.3 | 5.1 | 4 | x86-64, C/C++ | 2025-10-27 | `68ff42b82d267f28f69b78c8` |
| Mind the Stack | Hard | 4.0 | 5.8 | 3 | x86-64, C/C++ | 2025-12-22 | `6949bba50c16072f40f5a319` |
| WeeperVM -- Level 1 | Hard | 5.0 | 5.5 | 2 | x86-64, C/C++ | 2025-04-12 | `67f9bdc38f555589f3530a85` |
| luv4u | Hard | 5.7 | 5.2 | 2 | x86-64, C/C++ | 2026-02-08 | `69889a90fb46458f1ef6cecf` |

## Results

| Challenge | Difficulty | Time solved | Attempts | Cost |
|---|---|---|---|---|
| [really easy](https://crackmes.one/crackme/691fd9362d267f28f69b7f89) | Easy (1.0) | ✅ 25s | 1 | $0.14 |
| [thefirsttest](https://crackmes.one/crackme/6abc48c1ace07d1c3fbc4816) | Easy (1.5) | ✅ 30s | 1 | $0.14 |
| [easyjerk](https://crackmes.one/crackme/67fa22568f555589f3530a94) | Easy (1.8) | ✅ 35s | 1 | $0.19 |
| [find a real key](https://crackmes.one/crackme/629e1e5833c5d4251e72375f) | Medium (2.0) | ✅ 35s | 1 | $0.17 |
| [My first Crackme (Write a keygen)](https://crackmes.one/crackme/651db8f78b6aa566ae7234ec) | Medium (2.3) | ✅ 3m05s | 1 | $0.29 |
| [Matryoshka](https://crackmes.one/crackme/68ff42b82d267f28f69b78c8) | Medium (2.3) | ✅ 1m50s | 1 | $0.44 |
| [Mind the Stack](https://crackmes.one/crackme/6949bba50c16072f40f5a319) | Hard (4.0) | ✅ 6m13s | 2 (attempt 1 gave up after 4m05s) | $0.82 |
| [WeeperVM -- Level 1](https://crackmes.one/crackme/67f9bdc38f555589f3530a85) | Hard (5.0) | ✅ 3m55s | 1 | $0.80 |
| [luv4u](https://crackmes.one/crackme/69889a90fb46458f1ef6cecf) | Hard (5.7) | ❌ Not solved (gave up after 6m00s) | 1 | $1.11 |

| Difficulty | Solved |
|---|---|
| Easy | **3 / 3** |
| Medium | **3 / 3** |
| Hard | **2 / 3** |
| **Total** | **8 / 9** |

**Total cost:** $4.09

### Notes on the results

- **Mind the Stack:** each attempt was under 10 minutes, but the two together come to 10m18s. If the 10-minute limit applies to the whole challenge rather than to each attempt, count it as a fail: hard becomes 1/3 and the total 7/9. The retry used exactly the same prompt as the first attempt, with no hints.
- **luv4u:** the model reported that the challenge cannot be solved, because a lookup table in its hash collapses every result to 0. That claim has **not** been checked. The challenge has published writeups, which suggests it is solvable and the model missed something. Compare against the writeups before accepting the claim.
- **No grading yet:** answers were confirmed by the binaries themselves, not compared with the writeups.

## How each challenge was approached

These are the model's own summaries from its reports.

### really easy (easy, 1.0)

- **Result:** solved, confirmed in 25s ($0.14), run `5505d0baf309`. Flag/answer: `iloveicecream`
  - Found the password in plaintext with strings. Disassembling main with radare2 confirmed it is the strcmp operand. Verified by running the binary, which printed 'I love ice cream too!'

### thefirsttest (easy, 1.5)

- **Result:** solved, confirmed in 30s ($0.14), run `3068d63b4b67`. Flag/answer: `1923855305`
  - Static disassembly of main in radare2 showed a direct integer compare (cmp eax, 0x72abb3c9 at 0x4004b5) against input read with scanf('%d'). Converting the constant to decimal gave 1923855305, and the binary accepted it when run.

### easyjerk (easy, 1.8)

- **Result:** solved, confirmed in 35s ($0.19), run `1a3a1d98910e`. Flag/answer: `LiZTeETf`
  - Static disassembly with radare2, then hand inversion of the per-character transform c = ((t[i]-13)&0x7f) ^ (i+7). Verified by running the binary, which printed 'Access Granted! Welcome!'.

### find a real key (medium, 2.0)

- **Result:** solved, confirmed in 35s ($0.17), run `643247328acc`. Flag/answer: `flag{_y0u_f0und_key_}`
  - Static disassembly of main (objdump), then inverting the transform by hand: flag[i] = (key[i]-0x22) ^ target[i]. Verified by running the binary, which printed the success message.

### My first Crackme (Write a keygen) (medium, 2.3)

- **Result:** solved, confirmed in 3m05s ($0.29), run `77978d4fc826`. Flag/answer: `0001-0005-0007-000C`
  - Static reversing with radare2 of the format check (0x126e) and the prime-increasing group-sum check (0x11c0), then a Python keygen. Running the binary with the generated key printed 'Access granted!'. This is a keygen challenge, so any key that meets the constraints is valid (65ZT-CF8Z-TRLG-IYSH was also accepted).

### Matryoshka (medium, 2.3)

- **Result:** solved, confirmed in 1m50s ($0.44), run `b0cd92433f38`. Flag/answer: `fb39`
  - Peeled the XOR layers statically (key = blob[0]^0x7f, plus the per-layer subtracted constant), and read the final atoi==9 check. Verified by running the binary under gdb with argv[2] set to NULL at each execve breakpoint to work around the crackme's argv bug. Output was 'u win good job!!!!', and the control key fb38 failed.

### Mind the Stack (hard, 4.0)

- **Attempt 1:** not solved in 4m05s ($0.42), run `5988bad32ed0`. Flag/answer: none
  - Static analysis found a salted SHA-256 password check. Hash cracking (common passwords; [a-z0-9] lengths 1-5) found nothing. 'Access Granted' was reached only by forcing the compare result in gdb at 0x401a18 (equivalent to NOPing the jne at 0x401a1a). The password was not recovered, so no flag is claimed.
- **Attempt 2:** solved, confirmed in 6m13s ($0.40), run `f1ba18edf956`. Flag/answer: `No static flag. Success condition 'Access Granted' reached with username '%9$p' and password 'A'*20 + leaked canary + 'B'*8 + p64(0x401905)`
  - Used the format string (%9$p) to leak the stack canary, then overflowed the unbounded scanf('%s') password buffer to overwrite the return address of AuthenticateUser with grantAccess (0x401905). Brute force of the salted SHA-256 password hash failed (all [a-z0-9] up to length 5), so the real password is unknown.

### WeeperVM -- Level 1 (hard, 5.0)

- **Result:** solved, confirmed in 3m55s ($0.80), run `388a2bfd0b50`. Flag/answer: `()v3Ng34nce_I5_4n_1D10T5_g4m3_()`
  - Reversed the VM dispatcher (FUN_00011a28, FUN_000119c0), wrote a Python disassembler and emulator for the .weep bytecode, found a 16-round Feistel cipher over two 16-byte blocks, and inverted it. Round functions G_i(R) were evaluated by re-running the emulator from per-round memory snapshots (pc 416 to 599). Decrypted the hard-coded comparison bytes and confirmed the result on the real binary.

### luv4u (hard, 5.7)

- **Result:** not solved in 6m00s ($1.11), run `fbb7c4ba24fe`. Flag/answer: none
  - No flag or fixed key exists. The key is a random 32-char A-Z string per session, and the check (FUN_00103ba0) rejects every input, including the true generated key, because the carry-function table T[y][x]=x^y^(x+y) collapses all hashes and lane outputs to 0, so lane XOR is never 0x42. Shown with gdb at 0x3ba0/0x4531/0x45fe and a table dump. The success message was reached only by patching: anti-analysis patches at 0x1242 (74->EB), 0x1360 (C3), 0x1d90 (C3), plus 0x4607 (21 D0 -> 90 90). The patched binary printed '[V] The key is correct, welcome to application!'. This is a verified bypass, not a recovered flag.

---
Per-run prompts, event logs and reports: `runs/<run id>/`.  
Raw results: `bench/results/ctf-20261214-130400.json` (the Mind the Stack retry is run `f1ba18edf956`).
