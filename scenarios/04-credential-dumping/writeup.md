# Scenario 4 — LSASS Credential Dump

## Objective
Detect a process opening a handle to LSASS memory with access rights
used to read credentials — the core action behind credential-dumping
tools such as Mimikatz, ProcDump, and comsvcs.dll MiniDump.

## MITRE ATT&CK
Tactic:    Credential Access
Technique: T1003.001 — OS Credential Dumping: LSASS Memory

## Attack Simulation
Run in an elevated shell on the Windows endpoint using ProcDump
(Microsoft-signed, so it reproduces the LSASS access pattern without
live malware):

    C:\Tools\Procdump\procdump.exe -accepteula -ma lsass.exe C:\Tools\lsass.dmp

`-ma` requests a full memory dump of lsass.exe — the same ProcessAccess
behaviour a credential dumper performs. Live malware samples are
reserved for the dedicated malware-analysis projects; this scenario
proves the detection using a safe, signed tool.

## Expected Event ID
Sysmon Event 10 — ProcessAccess
(This is the first scenario sourced from the Sysmon channel rather than
the Windows Security log.)

## Sigma Rule
title: LSASS Process Access - Possible Credential Dump
id: c4e8d1b2-6f3a-4e9c-8d7b-2a1f5c0e9b3d
status: experimental
description: >
  Detects a process opening a handle to lsass.exe with access rights
  commonly used to read process memory (credential dumping). Supporting
  evidence is the granted-access mask; known-legitimate accessors are
  suppressed.
references:
    - https://attack.mitre.org/techniques/T1003/001/
logsource:
    product: windows
    category: process_access
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess:
            - '0x1010'
            - '0x1410'
            - '0x1438'
            - '0x143a'
            - '0x1fffff'
    filter_legit:
        SourceImage|endswith:
            - '\wazuh-agent.exe'
            - '\MsMpEng.exe'
            - '\wininit.exe'
    condition: selection and not filter_legit
falsepositives:
    - Security tooling and system processes legitimately accessing LSASS
      (verify SourceImage path and signature against known-good)
level: high
tags:
    - attack.t1003.001
    - attack.credential_access

## Custom Wazuh Rule Written
Sysmon Event 10 has no stock Wazuh rule that alerts on it, so the
detection chains from the Sysmon Event 10 group rather than a numeric
parent SID. A second rule suppresses confirmed-legitimate accessors


## SIEM Alert — Key Fields
| Field                  | Value                                      |
|------------------------|--------------------------------------------|
| Timestamp              | 2026-12-10T12:37Z                          |
| Hostname               | DESKTOP-RCE65JQ                            |
| Agent                  | wazuh-win (ID: 001)                        |
| Sysmon Event ID        | 10 (ProcessAccess)                         |
| Source Image           | ...\procdump.exe                           |
| Target Image           | ...\lsass.exe                              |
| Granted Access         | 0x1fffff (full access)                     |
| Subject User           | Infinity                                   |
| Wazuh Rule ID          | 100006 (custom, level 12)                  |
| Built-in Rule ID       | none — no stock rule alerts on Event 10    |

## Triage Verdict
TRUE POSITIVE — High Priority

Rationale:
- A non-system process (procdump.exe) opened a handle to lsass.exe —
  LSASS holds credential material and is not accessed by arbitrary
  user processes under normal operation
- Granted-access mask includes memory-read rights, the prerequisite for
  dumping credentials from process memory
- No legitimate business reason for this process to read LSASS memory
- In a real incident, the dump file (lsass.dmp) is the exfiltration
  target — credentials are extracted offline with Mimikatz

## Investigative Notes
Key pivot points for real incident:
- Identify the SourceImage process lineage — what spawned the dumper
- Locate and secure/remove any dump file written to disk (Event 11
  FileCreate for a .dmp written by the same process)
- Force-reset credentials for all accounts with sessions on the host —
  assume everything in LSASS is compromised
- Hunt other endpoints for the same SourceImage or access pattern
- Check Defender/EDR logs — credential-theft protection may have also
  flagged or blocked the same operation (defense in depth)

## Detection Engineering: tuning out a real false positive
The first version of this rule fired on wazuh-agent.exe — the Wazuh
agent itself legitimately opens a handle to LSASS, and its access mask
matched the detection. This was a genuine false positive surfaced during
testing, not a synthetic one.

Fix: a chained suppression rule (100007, level 0) that drops the alert
when SourceImage is a confirmed-legitimate accessor. The base rule still
evaluates; the suppression silences the known-good source.

Known limitation: source-image whitelisting is itself an attack surface
— an attacker who renames a dumper to wazuh-agent.exe would be
suppressed. In production this allow-list would be paired with a full
path check (confirming the binary runs from its real install directory)
and/or a signature check. Out of scope for the lab, noted as the
hardening path.

## Validation: positive and negative testing
Positive — ProcDump dumping lsass fired 100006 at level 12, with
SourceImage procdump.exe and TargetImage lsass.exe.

Negative — the Wazuh agent's own periodic LSASS access (triggered by
restarting WazuhSvc) was correctly suppressed by 100007 and did NOT
raise a 100006 alert. This proves the rule detects the dumper while
staying silent on a legitimate accessor.

## Note: no stock parent rule for Sysmon Event 10
Wazuh decodes Sysmon Event 10 but ships no rule that alerts on it, so
there was no stock rule.id to chain from. Confirmed via wazuh-logtest
(no triggered rule on a raw Event 10). The custom rule therefore chains
from the Sysmon Event 10 group (`if_group`) rather than a numeric
`if_sid` parent.