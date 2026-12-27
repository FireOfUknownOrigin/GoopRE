# Analysis Profile: Network and IOCs

This profile is added to the GoopRE Analyst Guide (`MalwareAnalysis.MD`). It sets depth, priorities and report sections only. Every rule in the base guide still applies: operating rules (§1), scope (§2), evidence standards (§3) and output format (§8). Where this profile seems to conflict with them, the base guide wins.

**Valid modes:** `historical`, `sherlock`

---

## Goal

Extract every indicator a defender can block or hunt for, and describe the sample's network behavior well enough to write network detections. This profile serves detection engineering and incident response, not a full behavioral writeup.

## Hard limits (restating base guide §1.2 and §2)

- Never resolve, connect to, or look up any domain, IP or URL found in the sample, not even to check whether it is live.
- Describe C2 protocols only so they can be detected. Never build a working client, server or emulator for attacker infrastructure.
- Defang every network indicator in prose and in the `iocs` values.

## Depth

- Complete triage, then do static analysis focused on network and config code paths.
- Follow cross-references from network APIs (`WinHttp*`, `InternetOpen*`, `WSAStartup`, `socket`/`connect`, `getaddrinfo`, `send`/`recv`) and from every URL, IP or domain-like string.
- Decrypt the config or string table if C2 data is encrypted. Record the algorithm, key and location.
- Check for domain generation algorithms (DGAs). If you find one, describe the algorithm and its seed. Generate a few sample domains only if the algorithm is fully recovered, and label them as derived.

## Priorities, in order

1. C2 endpoints: domains, IPs, ports, URI paths, and fallback or rotation logic
2. Protocol structure: transport, encoding or encryption, beacon format, and how commands are dispatched
3. Request fingerprints: user agent, headers, TLS settings such as a pinned certificate or a JA3 if it can be derived statically, and the beacon interval and jitter
4. Host IOCs: mutexes, dropped file paths, registry keys, services, scheduled tasks and named pipes
5. File IOCs: hashes of the sample and of any embedded or dropped payloads
6. Network and host detections

In `sherlock` mode, answer `QUESTIONS` first, then use the remaining budget on the priorities above.

## IOC rules

- Every IOC needs `context`: where in the binary it came from (address, function or decrypted blob) and what it is used for.
- Rate fidelity using base guide §7. Downgrade shared hosting, CDNs, cloud storage and legitimate services to `low`, and say why.
- Separate **observed** indicators (present in the binary or decrypted from it) from **derived** ones (DGA output, computed values). Prefix derived ones with `derived:` in `context`.
- Deduplicate. List each indicator once, with all of its locations.

## Report sections

Set `sections` to these titles, in this order:

1. `Overview`: what the sample talks to and how, in 3-5 sentences.
2. `Network behavior`: protocol, beaconing and command structure, with evidence.
3. `Configuration`: where the config is stored, how it is decrypted, and the decoded fields.
4. `Network indicators`: defanged, with fidelity ratings.
5. `Host indicators`
6. `Detection candidates`: at least one DRAFT Suricata rule if a protocol fingerprint exists, plus YARA or Sigma rules, each with notes on false positives.

`phases_completed` should include `"static"`. Skip non-network behavior unless it explains a network indicator.
