# Scenario 5 — Encoded / Obfuscated PowerShell

## Objective
Detect execution of obfuscated or encoded PowerShell — a common
technique for hiding malicious commands from signature-based tools and
casual log review.

## MITRE ATT&CK
Tactic:    Execution
Technique: T1059.001 — Command and Scripting Interpreter: PowerShell

## Attack Simulation
Run in an elevated PowerShell session on the Windows endpoint:

    powershell.exe -enc dwBoAG8AYQBtAGkA          # base64 "whoami"
    powershell.exe -Command "IEX 'Write-Output test'"   # IEX obfuscation marker

Both are benign payloads used only to generate the telemetry signature —
no malicious action is performed.

## Telemetry Prerequisite
This scenario required enabling PowerShell Script Block Logging before
any detection was possible:

    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

Without this, Event 4104 is only logged for blocks PowerShell itself
deems suspicious — an attacker's encoded command may never be recorded.
The PowerShell Operational channel also had to be added to the agent's
ossec.conf as a forwarded eventchannel.

## Expected Event ID
Event 4104 — PowerShell Script Block Logging (decoded script content)
Channel: Microsoft-Windows-PowerShell/Operational

## Sigma Rule
title: Obfuscated PowerShell Script Block
id: d9f4a2c1-7e8b-4c3d-9a6f-1b5e0d8c2a4f
status: experimental
description: >
  Detects PowerShell script blocks (EID 4104) containing obfuscation or
  download-cradle indicators — base64 decoding, Invoke-Expression,
  remote download, or in-memory decompression.
references:
    - https://attack.mitre.org/techniques/T1059/001/
logsource:
    product: windows
    service: powershell
detection:
    selection:
        EventID: 4104
    indicators:
        ScriptBlockText|contains:
            - 'FromBase64String'
            - 'Invoke-Expression'
            - 'IEX '
            - 'DownloadString'
            - 'DownloadFile'
            - 'GzipStream'
            - 'DeflateStream'
    condition: selection and indicators
falsepositives:
    - Legitimate administration or tooling using IEX or remote download
      (verify script content and originating user)
level: high
tags:
    - attack.t1059.001
    - attack.execution

## Custom Wazuh Rule
Rule 100009 (level 12) — chains from the `powershell` group, matches
EID 4104 and obfuscation indicators in scriptBlockText.
See `rules/scenario-5.xml` (or local_rules.xml).

## SIEM Alert — Key Fields
| Field                  | Value                                      |
|------------------------|--------------------------------------------|
| Timestamp              | 2026-12-11T11:26:03Z                       |
| Hostname               | DESKTOP-RCE65JQ                            |
| Agent                  | wazuh-win (ID: 001)                        |
| Event ID               | 4104 (Script Block Logging)                |
| Channel                | Microsoft-Windows-PowerShell/Operational   |
| Script Block Text      | IEX 'Write-Output test'                    |
| Provider               | Microsoft-Windows-PowerShell               |
| Wazuh Rule ID          | 100009 (custom, level 12)                  |
| Built-in Rule ID       | none — no stock rule alerts on 4104         |

## Triage Verdict
TRUE POSITIVE — High Priority

Rationale:
- Script block contains Invoke-Expression (IEX), used to execute code
  built or fetched at runtime — a hallmark of obfuscated/fileless attacks
- 4104 captures the decoded content, so obfuscation intended to hide the
  command from the command line is defeated at the script-block layer
- No legitimate business reason for IEX-wrapped execution in this context

## Investigative Notes
Key pivot points for real incident:
- Read the full scriptBlockText — 4104 shows exactly what ran, decoded
- Correlate scriptBlockId across multiple 4104 events — large scripts are
  logged in multiple blocks sharing one ID
- Identify the parent process that launched PowerShell (Office app,
  wscript, a service = suspicious)
- Check for download cradles (DownloadString/DownloadFile) and the remote
  host they reach — that URL/IP is the primary IOC

## Detection Engineering: a telemetry gap and the pivot
The initial plan used Sysmon Event 1 (ProcessCreate) to detect the `-enc`
flag on the command line (planned rule 100008). During testing, the
Event 1 records contained the `image` field (powershell.exe) but NO
`commandLine` field — this endpoint's Sysmon configuration does not
capture command-line arguments. Command-line-based detection was
therefore impossible and rule 100008 was removed.

Detection pivoted entirely to Event 4104 (Script Block Logging). This is
the stronger signal regardless: 4104 records the decoded script content,
so it detects malicious PowerShell by what it does, not by how it was
invoked — and it does not depend on command-line capture being enabled.

Lesson: detection coverage depends on what telemetry is actually
captured, not on what rule you write. A command-line rule is worthless if
command-line logging is off. Confirming the field exists in a real event —
before trusting the rule — is what surfaced this.

## Known limitation
4104 does not fire on an encoded command whose decoded payload is benign
and contains no indicators (e.g. `-enc` of plain `whoami`). This is
acceptable: a benign encoded command is not a threat. The rule targets
malicious content, not the act of encoding. Full coverage of the encoding
act itself would require command-line capture (see above) or AMSI
telemetry.