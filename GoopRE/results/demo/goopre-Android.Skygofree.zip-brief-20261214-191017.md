# GoopRE report: historical/android/skygofree/Android.Skygofree.zip

| Field | Value |
|---|---|
| Sample | historical/android/skygofree/Android.Skygofree.zip |
| SHA-256 | unknown |
| Mode | historical |
| Analysis type | brief (profiles/brief.md) |
| Verdict | malicious |
| Confidence | high |
| Model | claude-opus-5-5 |
| Disassembler | jadx |
| Started | 2026-12-14T19:08:18.223Z |
| Finished | 2026-12-14T19:10:17.841Z |
| Tokens (in / out) | 138295 / 6102 |
| Estimated cost (USD) | 0.2929 |

## Overview

Malicious. The archive holds two Android APKs. Skygofree_exploits.zip is com.sysmanager, labelled 'System Update' (SHA-256 e6aba762...). Skygofree_pe.jar is core.syncsystem, labelled 'Syncsystem' (SHA-256 af848999...). Both are plain DEX bytecode with no packer, and jadx decompiled them cleanly. com.sysmanager is a full surveillance implant. It takes commands over FCM/GCM and SMS, collects SMS, contacts, call logs, location, browser history, camera photos and audio, plus WhatsApp, Facebook and Gmail databases, opens a reverse connection to 54.67.109.199:21070, and uses RSA plus AES-CTR. core.syncsystem is an earlier or lighter agent that registers with 217.194.13.133 and downloads further APKs and zip payloads.

## Key capabilities

1) Observed: a reverse connection to a hardcoded host and port (Costanti.HOST/PORT, StartReverse). 2) Observed: theft of messaging-app databases (AndroidMDMSupport, /data/data/com.whatsapp/databases/). 3) Observed: audio recording and camera capture (AndroidSystemService.setAudioSource, AndroidCamera.takePicture). 4) Observed: a command set received over C2 and SMS, which includes install_apk, call recording, GPS, contacts and the reverse connection. 5) Inferred: use of root through su and libsuperuser to read app data and install packages.

## Top indicators

54.67.109[.]199:21070 (reverse connection, medium). 217.194.13[.]133 under /app/agent/ (C2, medium). hxxp://217.194.13[.]133/RELEASE/reborn.apk and reborn_ac.apk (high). hxxp://217.194.13[.]133/update_set.zip (high). url[.]plus /app/pro/ and /Updates/agent/commands (medium). 79.3.197[.]89 /app/pro/ (medium). Package names com.sysmanager and core.syncsystem (medium). The fake WiFi network 'freeWifi' with password freeWifi12345 (high). APK SHA-256 values e6aba7629608a525b020f4e76e4694d6d478dd9561d934813004b6903d66e44c and af848999a4b8df0e33f5a05a618c83d1f3052d4026ab77b2acf66def71df754e (high).

## Recommended next step

A Full-Scope run is worth it. It should map the full command handler, the RSA/AES-CTR protocol and how keys are exchanged (req_server_key.php), and the reverse-connection protocol in StartReverse. It should also check whether root exploits or the downloaded payloads (update_set.zip, reborn*.apk) are fetched at runtime, because this APK contains no native exploit binaries even though its file name includes 'exploits'. A Network and IOCs run would also give quick value for blocklisting.

## Findings

| Claim | Tier | Confidence | Evidence | ATT&CK | From binary |
|---|---|---|---|---|---|
| Hardcoded reverse connection to 54.67.109.199 on port 21070, started from Main, MainWeb and OnBootReceiver | observed | high | com/sysmanager/costanti/Costanti.java: HOST="54.67.109.199", PORT="21070", REVERSE_ENABLED=true; OnBootReceiver.java:83 new StartReverse().execute(..., Costanti.HOST, Costanti.PORT); StartReverse.REVERSE_URL="http://url.plus/Updates/" | T1437 (verify) | yes |
| Steals WhatsApp, Facebook, Messenger and Gmail databases from other apps' private data directories, which requires root | observed | high | system/AndroidMDMSupport.java:27 Social("/data/data/com.whatsapp/databases/", upload_whatsapp_msgstore.php...); strings /data/data/com.facebook.katana/databases/, com.facebook.orca, com.google.android.gm; eu.chainfire libsuperuser and the "su" string are present | T1409 (verify) | yes |
| Records audio and takes camera photos | observed | high | system/AndroidSystemService.java:162 mRecorder.setAudioSource(1); system/AndroidCamera.java:165 camera.takePicture; manifest requests RECORD_AUDIO and CAMERA | T1429 (verify) | yes |
| Collects SMS, contacts, call log, browser history, location, cell info, app list and files, and uploads them to C2 PHP endpoints | observed | high | Costanti: URL_PATH_MAIN http://url.plus/app/pro/ with upload_sms.php, upload_rubrica.php, upload_reg_call.php, upload_history.php, register_gps.php, upload_cella.php, upload_filesystem.php; permissions READ_SMS, READ_CONTACTS, READ_CALL_LOG, READ_HISTORY_BOOKMARKS, ACCESS_FINE_LOCATION | T1636 (verify) | yes |
| Can be controlled by SMS commands and push messages. Commands include install_apk, reverse, call_recording_y, gps_y, wifi, whatsapp_msg and social | observed | high | Command strings in MessageManagement and AndroidMessagingService; Costanti SMS_GET_COMMANDS "bit.lo/rox", SMS_COMMANDS_URL http://url.plus/Updates/agent/commands; SmsReceiver; Firebase messaging service | T1481 (verify) | yes |
| Can force the device onto an attacker-controlled WiFi network named 'freeWifi' (password freeWifi12345) | inferred | moderate | Costanti SMS_WIFI_SSID="freeWifi", SMS_WIFI_PWD="freeWifi12345", SMS_CONNECT_WIFI "bit.lo/wi"; CHANGE_WIFI_STATE permission |  | yes |
| C2 traffic is encrypted with RSA/ECB/PKCS1 plus AES/CTR, using an embedded device private key and gateway public keys | observed | high | cryptoutils/CryptoUtils.java:26 "AES/CTR/NoPadding"; RSAUtils.java:19 "RSA/ECB/PKCS1Padding"; Costanti.privateKeyDevice, pubKeyGw, pubKeyServerDest | T1521 (verify) | yes |
| Second APK (core.syncsystem) registers with 217.194.13.133 and downloads further payloads (reborn.apk, reborn_ac.apk, update_set.zip) | observed | high | j2 HTTPEvents.java:41/74 register.php and events.php; sms/SmsListener.java:49 reborn.apk; MessageManagement.java:76 reborn_ac.apk; methods/UpdateZip.java:28 update_set.zip | T1407 (verify) | yes |
| Persists across reboots and disguises itself as a system update | observed | high | RECEIVE_BOOT_COMPLETED with OnBootReceiver in both APKs; app label 'System Update'; DeviceAdmin receiver AndroidDeviceAdministrator; AccessibilityService and NotificationListener declared | T1624.001 (verify) | yes |

## Indicators of compromise

| Type | Value | Fidelity | Context |
|---|---|---|---|
| sha256 | e6aba7629608a525b020f4e76e4694d6d478dd9561d934813004b6903d66e44c | high | Skygofree_exploits.zip (APK com.sysmanager) |
| sha256 | af848999a4b8df0e33f5a05a618c83d1f3052d4026ab77b2acf66def71df754e | high | Skygofree_pe.jar (APK core.syncsystem) |
| ip | 54.67.109[.]199:21070 | medium | Reverse-connection host and port (Costanti.HOST/PORT) |
| url | hxxp://217.194.13[.]133/app/agent/ | medium | core.syncsystem C2 (register.php, events.php, ser.php) |
| url | hxxp://217.194.13[.]133/RELEASE/reborn.apk | high | Payload download (also reborn_ac.apk) |
| url | hxxp://217.194.13[.]133/update_set.zip | high | Payload zip download |
| url | hxxp://url[.]plus/app/pro/ | medium | com.sysmanager main C2 upload path |
| url | hxxp://url[.]plus/Updates/agent/commands | medium | SMS command URL and reverse URL base |
| url | hxxp://79.3.197[.]89/app/pro/ | medium | Alternate C2 path string |
| path | WiFi SSID freeWifi / password freeWifi12345 | high | Forced WiFi connection config in Costanti |

## Recognition

Skygofree Android spyware (publicly reported in 2018, attributed by vendors to an Italian commercial vendor; no attribution is made here): The sample path and file names say Skygofree. The code matches public descriptions: Italian identifiers (Costanti, rubrica, registro_chiamate), a reverse shell, WhatsApp theft, a forced WiFi connection and reborn payloads. All findings above come from evidence in this binary.

## Assumptions

- The outer archive contained two APKs; both were analysed as parts of the same sample set.
- ATT&CK Mobile IDs are given from memory and are marked verify:true.

## Open questions

- No native root-exploit binaries were found in Skygofree_exploits.zip even though the file name says 'exploits'. Are the exploits delivered at runtime through update_set.zip or reborn*.apk?
- What protocol does StartReverse use (reverse shell or proxy)?
- What is the key-exchange flow through req_server_key.php, and what is getKey() in Costanti?
- What do the AccessibilityService and NotificationListener actually collect?

---
Generated by GoopRE v0.1. LLM-generated analysis: verify before acting on it. Detection rules are drafts.
