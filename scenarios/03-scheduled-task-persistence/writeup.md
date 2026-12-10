# Scenario 3 — Scheduled Task Persistence

## Objective
Detect creation of a scheduled task configured to run a script
interpreter or LOLBin — a common persistence mechanism that survives
reboots and re-establishes attacker access at logon or boot.

## MITRE ATT&CK
Tactic:    Persistence / Privilege Escalation
Technique: T1053.005 — Scheduled Task

## Attack Simulation
Command run in elevated PowerShell on the Windows endpoint:

    schtasks /create /tn "Scen3Test" /tr "powershell.exe -w hidden -c calc" /sc onlogon /ru SYSTEM

Creates a logon-triggered task that launches a hidden PowerShell
process as SYSTEM — mimicking an attacker planting persistence after
initial access.

## Expected Event ID
4698 — A scheduled task was created

## Sigma Rule
title: Suspicious Scheduled Task Created - Interpreter or SYSTEM Context
id: b7d2f3a1-4c6e-4a9b-9f1d-2e8c5b0a7f4d
status: experimental
description: >
  Detects creation of a scheduled task (EID 4698) whose action invokes
  a script interpreter or LOLBin, or that runs under the SYSTEM account —
  indicative of persistence via Scheduled Task/Job.
references:
    - https://attack.mitre.org/techniques/T1053/005/
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4698
    suspicious_action:
        TaskContent|contains:
            - 'powershell'
            - 'pwsh'
            - 'cmd.exe'
            - 'wscript'
            - 'cscript'
            - 'mshta'
            - 'rundll32'
            - 'regsvr32'
            - '\AppData\'
            - '\Temp\'
            - '\Users\Public\'
    runs_as_system:
        TaskContent|contains: '<UserId>S-1-5-18</UserId>'
    condition: selection and suspicious_action
falsepositives:
    - Legitimate admin automation invoking scripts (verify author and
      task action against change records)
level: high
tags:
    - attack.t1053.005
    - attack.persistence

## Custom Wazuh Rule Written
Two-tier design — a base rule for suspicious task content, and a
chained rule that escalates when the same task also runs as SYSTEM.


## SIEM Alert — Key Fields
| Field                  | Value                                      |
|------------------------|--------------------------------------------|
| Timestamp              | 2026-12-10T06:21:21.433Z                   |
| Hostname               | DESKTOP-RCE65JQ                            |
| Agent                  | wazuh-win (ID: 001)                        |
| Event ID               | 4698                                       |
| Task Name              | \Scen3Test                                 |
| Subject User           | Infinity                                   |
| Task Action            | powershell.exe -w hidden -c calc           |
| Principal (RunAs)      | S-1-5-18 (SYSTEM)                          |
| Trigger                | LogonTrigger                               |
| Wazuh Rule ID          | 100005 (custom, level 13)                  |
| Built-in Rule ID       | 60228 (individual 4698 detection)          |

## Triage Verdict
TRUE POSITIVE — High Priority

Rationale:
- Logon-triggered task launching a hidden PowerShell process with no
  legitimate business purpose — classic persistence pattern
- Runs as SYSTEM (S-1-5-18), granting highest privilege on every logon
- '-w hidden' flag conceals the window from the user — intent to evade
- Task action invokes a script interpreter, not a signed application

## Investigative Notes
Key pivot points for real incident:
- Trace ClientProcessId (5188) and ParentProcessId (6520) to identify
  what process created the task — the dropper
- Hunt for additional persistence: Run keys, services, WMI event
  subscriptions, startup folder
- Sweep other endpoints for the same task name or task content —
  indicates campaign-wide deployment
- Review EID 4702 (task updated) — attackers also hijack existing
  legitimate tasks rather than create new ones

## Detection Engineering: two-tier severity design
This scenario uses two chained rules rather than one. Tier 1 (100004,
level 10 / Medium) fires on any task whose content invokes an
interpreter, LOLBin, or user-writable path. Tier 2 (100005, level 13 /
High) chains from Tier 1 and fires only if that already-suspicious task
also runs as SYSTEM — the privilege-escalation signal.

The purpose is grading severity by attacker progress, not by keyword
presence. A benign user task calling PowerShell stops at Medium; a
hidden SYSTEM task escalates to High automatically.

## Validation: positive and negative testing
Positive test — the malicious task fired 100005 at level 13, confirming
both tiers chained correctly.

Negative test — a benign task was created to confirm the rule
discriminates:

    schtasks /create /tn "Scen3Benign" /tr "notepad.exe" /sc onlogon

This fired only the stock rule 60228 (level 4) — no custom rule
triggered. This proves the detection targets suspicious task content
specifically, not scheduled-task creation in general. A rule that fires
on every task is as useless as one that fires on none; the negative
test is what separates the two.

## Note: field encoding
The task XML is stored in taskContent with HTML-escaped angle brackets
(`&lt;` / `&gt;`). The Tier 2 rule matches `&lt;UserId&gt;S-1-5-18&lt;/UserId&gt;`
accordingly — matching literal `<UserId>` would fail silently. Confirmed
with wazuh-logtest before deployment.