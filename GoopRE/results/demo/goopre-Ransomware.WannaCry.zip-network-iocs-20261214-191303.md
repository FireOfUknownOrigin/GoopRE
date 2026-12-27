# GoopRE report: historical/windows/wannacry/Ransomware.WannaCry.zip

| Field | Value |
|---|---|
| Sample | historical/windows/wannacry/Ransomware.WannaCry.zip |
| SHA-256 | ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa |
| Mode | historical |
| Analysis type | network-iocs (profiles/network-iocs.md) |
| Verdict | malicious |
| Confidence | high |
| Model | claude-opus-5-5 |
| Disassembler | radare2 |
| Started | 2026-12-14T19:10:45.150Z |
| Finished | 2026-12-14T19:13:03.187Z |
| Tokens (in / out) | 251333 / 12523 |
| Estimated cost (USD) | 0.5174 |

## Overview

The sample (SHA-256 ed01ebfb...e41aa, 3,514,368 bytes, PE32 GUI i386) is the WannaCry/WanaCrypt0r ransomware dropper and encryptor (tasksche.exe). It is not the SMB worm component. The dropper itself imports no network APIs: no WinInet, WinHTTP or WS2_32 imports were found in rabin2 -i. So it has no HTTP kill-switch domain and no SMB propagation code. All of its network behavior happens through its payloads. These sit in a password-protected zip resource (XIA/2058, password WNcry@2ol7), which holds a config file c.wnry. That file lists 5 Tor hidden-service C2 addresses and a fallback Tor download URL (dist.torproject[.]org). It also holds a bundled Tor client (s.wnry) and a decryptor/payment GUI (u.wnry, @WanaDecryptor@.exe), which imports WS2_32 and talks to the .onion C2 through Tor's local SOCKS proxy on 127.0.0.1. Three hardcoded Bitcoin ransom addresses are in the dropper; one is picked at random and written into c.wnry.

## Network behavior

Dropper (ed01...exe): Observed. No network imports. The import list contains only KERNEL32, ADVAPI32 (registry, service, CryptReleaseContext), USER32 wsprintfA and MSVCRT. Observed. main (0x402010) copies itself to tasksche.exe (0x402061/CopyFileA). It extracts resource XIA/2058 with password WNcry@2ol7 (0x4020c8 -> fcn.00401dab). It calls fcn.00401e9e to write a Bitcoin address into c.wnry. It runs 'attrib +h .' and 'icacls . /grant Everyone:F /T /C /Q' (0x4020dc/0x4020e8). It loads the in-memory DLL from t.wnry and calls its export TaskStart (0x402145). Decryptor u.wnry: Observed. It imports WS2_32 by ordinal (18 select, 4 connect, 10 ioctlsocket, 2 bind, 23 socket, 9 htons, 52 gethostbyname, 11 inet_addr, 151 __WSAFDIsSet). It contains the strings 'tor.exe', 'TaskData', 'taskhsvc.exe', '127.0.0.1', 's.wnry', 'c.wnry', and the message 'your Internet Service Provider (ISP) does not block connections to the TOR Network!'. Inferred: u.wnry unpacks the Tor client from s.wnry (zip holding Tor/tor.exe, ssleay32.dll, zlib1.dll, etc.) into a TaskData folder, runs it as taskhsvc.exe, and connects to the local SOCKS proxy at 127.0.0.1. Through that proxy it reaches one of the 5 .onion hosts listed in c.wnry, separated by ';', which suggests failover rotation. The C2 is used for ransom payment checks and victim/key messaging (the .res/.eky/.dky file formats are in u.wnry). If s.wnry is not available, the fallback is to download tor-win32-0.2.9.10.zip from the Tor Project URL in c.wnry. The exact SOCKS port and beacon format were not recovered from code in this run. On the wire, traffic is Tor (TLS to Tor relays), so the .onion names will not appear in network traffic. Detection needs to rely on Tor traffic from an unexpected host, an HTTPS request to dist.torproject.org for tor-win32-0.2.9.10.zip, and the taskhsvc.exe process. u.wnry also contains the payment-help URLs http://www.btcfrog[.]com/qr/bitcoinPNG.php?address=%s (QR image), google.com and wikipedia.org. These are legitimate services and only matter as weak context.

## Configuration

Storage: the config is c.wnry, inside the zip resource XIA/2058 (file offset 0x100f0, size 3,446,325). The zip is protected with the password 'WNcry@2ol7' (hardcoded string at 0x40f52c, used by main at 0x4020c8). c.wnry (780 bytes, SHA-256 055c7760512c98c8d51e4427227fe2a7ea3b34ee63178fe78631fa8aa6d15622) is plaintext once extracted, with fixed-offset fields. At offset 0xB2 is a Bitcoin address slot, empty in the shipped file. fcn.00401e9e loads c.wnry (fcn.00401000), picks one of three addresses with rand()%3 (0x401ed0), strcpy()s it in, and writes the file back. At offset 0xE4 is the C2 list: 'gx7ekbenv2riucmf.onion;57g7spgrzlojinas.onion;xxlvbrloxvriy2c5.onion;76jdd2ir2embyv47.onion;cwwnhwhlz52maqm7.onion;'. At offset 0x1DE is the Tor fallback URL 'https://dist.torproject.org/torbrowser/6.5.1/tor-win32-0.2.9.10.zip'. The hardcoded Bitcoin addresses are at 0x40f440, 0x40f464 and 0x40f488: 115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn, 12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw and 13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94. Other zip members: b.wnry (ransom bitmap), r.wnry (ransom note text), s.wnry (Tor zip), t.wnry (encrypted DLL, 'WANACRY!' header), u.wnry (decryptor), taskdl.exe, taskse.exe and msg/m_*.wnry (28 languages). There is no DGA.

## Network indicators

Observed in c.wnry at offset 0xE4 (Tor C2, high fidelity): gx7ekbenv2riucmf[.]onion, 57g7spgrzlojinas[.]onion, xxlvbrloxvriy2c5[.]onion, 76jdd2ir2embyv47[.]onion, cwwnhwhlz52maqm7[.]onion. Observed in c.wnry at offset 0x1DE (Tor client download, medium as an exact URL, low as a domain because torproject.org is legitimate): hxxps://dist[.]torproject[.]org/torbrowser/6.5.1/tor-win32-0.2.9.10.zip. Observed in u.wnry (low; legitimate service shown in the ransom GUI): hxxp://www[.]btcfrog[.]com/qr/bitcoinPNG.php?address=%s. Observed: local SOCKS to 127.0.0.1 in u.wnry (low). Bitcoin payment addresses (high, for blockchain and payment hunting, not network): 115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn, 12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw, 13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94.

## Host indicators

Mutex: Global\MsWinZonesCacheCounterMutexA, checked with OpenMutexA in fcn.00401eff (0x401f08). Dropped or copied files: tasksche.exe (0x40f4d8, CopyFileA in main 0x40206f). Install directories are built from the format strings '%s\ProgramData' and '%s\Intel' (0x40f40c/0x40f3f8, used by fcn.00401b5f when run with /i). Files: c.wnry, t.wnry, u.wnry (@WanaDecryptor@.exe), s.wnry, b.wnry, r.wnry, taskdl.exe, taskse.exe, msg\m_*.wnry, 00000000.res, 00000000.pky/.eky (format strings %08X.res/.pky/.eky/.dky in u.wnry), the TaskData folder holding tor.exe renamed to taskhsvc.exe. Encrypted file marker: 'WANACRY!' (0x40eb7c). Registry: HKCU/HKLM\Software\WanaCrypt0r (wide strings 0x40e04c and 0x40e034, RegCreateKeyW in fcn.004010fd), with the current directory stored as a value. Service: fcn.00401f5d/fcn.00401ce8 create a service that runs 'cmd.exe /c "<path>\tasksche.exe"' (format string 'cmd.exe /c "%s"' at 0x40f42c; CreateServiceA import). Commands: 'attrib +h .' and 'icacls . /grant Everyone:F /T /C /Q'. Embedded payload hashes (SHA-256): taskdl.exe 4a468603fdcb7a2eb5770705898cf9ef37aade532a7964642ecd705a74794b79; taskse.exe 2ca2d550e603d74dedda03156023135b38da3630cb014e3d00b1263358c5f00d; u.wnry b9c5d4339809e0ad9a00d4d3dd26fdf44a32819a54abf846bb9b560d81391c25; t.wnry 97ebce49b14c46bebc9ec2448d00e1e397123b256e2be9eba5140688e7bc0ae6; s.wnry e18fdd912dfe5b45776e68d578c3af3547886cf1353d7086c8bee037436dff4b; c.wnry 055c7760512c98c8d51e4427227fe2a7ea3b34ee63178fe78631fa8aa6d15622; b.wnry d5e0e8694ddc0548d8e6b87c83d50f4ab85c1debadb106d6a6a794c3e746f4fa; r.wnry 402751fa49e0cb68fe052cb3db87b05e71c1d950984d339940cf6b29409f2a7c.

## Detection candidates

DRAFT Suricata 1 (fallback Tor download; FP risk medium, because legitimate users may download this exact Tor build): alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"DRAFT WannaCry-style fallback Tor client download tor-win32-0.2.9.10.zip"; flow:established,to_server; http.uri; content:"/torbrowser/6.5.1/tor-win32-0.2.9.10.zip"; endswith; classtype:trojan-activity; sid:9000101; rev:1;). Note: the original request is HTTPS, so this only fires where TLS is inspected. As an alternative, alert on a TLS SNI of dist.torproject.org from servers or workstations that should never use Tor (FP medium). DRAFT Suricata 2 (FP low-medium): alert dns $HOME_NET any -> any any (msg:"DRAFT WannaCry .onion C2 leaked to DNS"; dns.query; content:"gx7ekbenv2riucmf.onion"; nocase; sid:9000102; rev:1;). Make one rule per onion. It will only fire on misconfiguration, because Tor resolves names internally. DRAFT YARA (FP low): rule MAL_WannaCry_Dropper_Config_20261214 { meta: description="Detects WannaCry dropper via hardcoded BTC addresses, mutex and zip password" author="GoopRE (LLM-generated)" hash="ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa" fp_risk="low - unique strings" status="DRAFT" strings: $btc1="115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn" ascii $btc2="12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw" ascii $btc3="13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94" ascii $mtx="Global\\MsWinZonesCacheCounterMutexA" ascii $pw="WNcry@2ol7" ascii $icacls="icacls . /grant Everyone:F /T /C /Q" ascii $onion="gx7ekbenv2riucmf.onion" ascii $wc="WANACRY!" ascii condition: uint16(0)==0x5A4D and filesize < 10MB and (2 of ($btc*) or $mtx or $pw or ($icacls and $wc) or $onion) }. DRAFT Sigma (process creation; FP low): title WannaCry Tor proxy masquerade; detection: Image endswith '\TaskData\Tor\taskhsvc.exe' OR (CommandLine contains 'icacls . /grant Everyone:F /T /C /Q') OR (Image endswith '\tasksche.exe' and CommandLine contains '/i'); level high. Note: icacls with this exact argument set may occasionally appear in admin scripts.

## Findings

| Claim | Tier | Confidence | Evidence | ATT&CK | From binary |
|---|---|---|---|---|---|
| The dropper imports no network APIs, so it has no HTTP kill-switch domain or SMB worm code. This is the encryptor/dropper component, not the worm. | observed | high | rabin2 -i: imports only KERNEL32/ADVAPI32/USER32(wsprintfA)/MSVCRT; no WININET/WINHTTP/WS2_32 |  | yes |
| Embedded payload zip resource XIA/2058 is protected with the password 'WNcry@2ol7' | observed | high | String at 0x40f52c pushed in main at 0x4020c8 before fcn.00401dab; the resource at file offset 0x100f0 (3,446,325 bytes) extracts with this password | T1027.009 (verify) | yes |
| Config c.wnry holds 5 Tor hidden-service C2 addresses in a ';'-separated failover list | observed | high | c.wnry offset 0xE4: gx7ekbenv2riucmf.onion;57g7spgrzlojinas.onion;xxlvbrloxvriy2c5.onion;76jdd2ir2embyv47.onion;cwwnhwhlz52maqm7.onion; | T1090.003 | yes |
| Fallback Tor client download URL from torproject.org | observed | high | c.wnry offset 0x1DE: https://dist.torproject.org/torbrowser/6.5.1/tor-win32-0.2.9.10.zip | T1105 | yes |
| The decryptor u.wnry talks to C2 over Tor using a local SOCKS proxy at 127.0.0.1, with tor.exe running as taskhsvc.exe in a TaskData folder | inferred | moderate | u.wnry imports WS2_32 ordinals 23 socket, 4 connect, 9 htons, 18 select; strings 'tor.exe','TaskData','taskhsvc.exe','127.0.0.1','s.wnry'; s.wnry is a zip containing Tor/tor.exe | T1090.003 | yes |
| One of three hardcoded Bitcoin addresses is chosen at random and written into c.wnry | observed | high | fcn.00401e9e: addresses at 0x40f488/0x40f464/0x40f440, rand() at 0x401ed0, strcpy at 0x401ee7, write-back via fcn.00401000 |  | yes |
| Single-instance mutex Global\MsWinZonesCacheCounterMutexA | observed | high | fcn.00401eff at 0x401f08 pushes the string, then OpenMutexA |  | yes |
| Persists and configures itself via a service and the Software\WanaCrypt0r registry key | observed | moderate | fcn.004010fd: wcscat 'Software\'+'WanaCrypt0r', RegCreateKeyW/RegSetValueExA; fcn.00401f5d/fcn.00401ce8 with CreateServiceA/StartServiceA imports and 'cmd.exe /c "%s"' at 0x40f42c | T1543.003 | yes |
| Hides its working directory and grants Everyone full control via attrib/icacls | observed | high | main 0x4020dc 'attrib +h .' and 0x4020e8 'icacls . /grant Everyone:F /T /C /Q' passed to fcn.00401064 (CreateProcessA) | T1222.001 | yes |
| The ransom GUI references a btcfrog QR-code service and legitimate help sites | observed | high | u.wnry strings: http://www.btcfrog.com/qr/bitcoinPNG.php?address=%s, https://www.google.com/search?q=how+to+buy+bitcoin, https://en.wikipedia.org/wiki/Bitcoin |  | yes |

## Indicators of compromise

| Type | Value | Fidelity | Context |
|---|---|---|---|
| sha256 | ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa | high | Sample (WannaCry dropper/encryptor); MD5 84c82835a5d21bbcf75a61706d8ab549 |
| domain | gx7ekbenv2riucmf[.]onion | high | c.wnry offset 0xE4 (zip resource XIA/2058); Tor C2 list entry 1 |
| domain | 57g7spgrzlojinas[.]onion | high | c.wnry offset 0xE4; Tor C2 list entry 2 |
| domain | xxlvbrloxvriy2c5[.]onion | high | c.wnry offset 0xE4; Tor C2 list entry 3 |
| domain | 76jdd2ir2embyv47[.]onion | high | c.wnry offset 0xE4; Tor C2 list entry 4 |
| domain | cwwnhwhlz52maqm7[.]onion | high | c.wnry offset 0xE4; Tor C2 list entry 5 |
| url | hxxps://dist[.]torproject[.]org/torbrowser/6.5.1/tor-win32-0.2.9.10.zip | medium | c.wnry offset 0x1DE; fallback Tor client download. Legitimate host, so only the exact path is meaningful |
| url | hxxp://www[.]btcfrog[.]com/qr/bitcoinPNG.php?address=%s | low | u.wnry string; Bitcoin QR image in the ransom GUI; third-party service |
| ip | 127.0.0.1 | low | u.wnry string; local Tor SOCKS proxy. Generic |
| mutex | Global\MsWinZonesCacheCounterMutexA | high | 0x40f4b4, OpenMutexA in fcn.00401eff |
| registry | Software\WanaCrypt0r | medium | Wide strings 0x40e04c+0x40e034, RegCreateKeyW in fcn.004010fd |
| path | tasksche.exe | medium | 0x40f4d8; self-copy (main 0x40206f) and service binary |
| path | %ProgramData%\<id>\ or %WINDIR%\Intel\<id>\ (format strings '%s\ProgramData', '%s\Intel') | low | 0x40f40c/0x40f3f8 used by the install routine |
| path | TaskData\Tor\taskhsvc.exe | high | u.wnry strings 'TaskData','taskhsvc.exe','tor.exe'; renamed Tor client |
| path | @WanaDecryptor@.exe / u.wnry; *.wnry files (c,t,s,b,r,u); 00000000.res/.pky/.eky | medium | Zip members of XIA/2058; format strings in u.wnry |
| sha256 | b9c5d4339809e0ad9a00d4d3dd26fdf44a32819a54abf846bb9b560d81391c25 | high | u.wnry (decryptor/Tor C2 client) from XIA/2058 |
| sha256 | 97ebce49b14c46bebc9ec2448d00e1e397123b256e2be9eba5140688e7bc0ae6 | high | t.wnry (encrypted encryptor DLL with TaskStart export) from XIA/2058 |
| sha256 | e18fdd912dfe5b45776e68d578c3af3547886cf1353d7086c8bee037436dff4b | medium | s.wnry (Tor client zip) from XIA/2058 |
| sha256 | 055c7760512c98c8d51e4427227fe2a7ea3b34ee63178fe78631fa8aa6d15622 | medium | c.wnry config as shipped (before the BTC address is written) |
| sha256 | 4a468603fdcb7a2eb5770705898cf9ef37aade532a7964642ecd705a74794b79 | high | taskdl.exe from XIA/2058 |
| sha256 | 2ca2d550e603d74dedda03156023135b38da3630cb014e3d00b1263358c5f00d | high | taskse.exe from XIA/2058 |
| sha256 | d5e0e8694ddc0548d8e6b87c83d50f4ab85c1debadb106d6a6a794c3e746f4fa | medium | b.wnry ransom bitmap |
| sha256 | 402751fa49e0cb68fe052cb3db87b05e71c1d950984d339940cf6b29409f2a7c | medium | r.wnry ransom note text |

## Recognition

WannaCry / WanaCrypt0r 2.0 ransomware dropper (tasksche.exe component, without the SMB worm or kill switch): Strings found in this run: 'WanaCrypt0r', 'WANACRY!', 'WNcry@2ol7', .wnry file set, mutex MsWinZonesCacheCounterMutexA, Tor .onion config. The filename SHA-256 matches the known sample.

## Assumptions

- Used pefile (python) and 7z to extract the resources and the password-protected inner zip. radare2 was used for all disassembly and cross-references.
- The C2 protocol inside u.wnry (SOCKS port, message format) was inferred from imports and strings only, not from disassembly.
- The CreateProcessA wrapper role of fcn.00401064 and the service creation in fcn.00401ce8 are inferred from call context and imports.

## Open questions

- Exact Tor SOCKS port and C2 message format used by u.wnry (not disassembled within budget)
- Registry value name written under Software\WanaCrypt0r
- Exact service name (likely derived from the computer name) and whether the mutex name gets a numeric suffix at runtime

---
Generated by GoopRE v0.1. LLM-generated analysis: verify before acting on it. Detection rules are drafts.
