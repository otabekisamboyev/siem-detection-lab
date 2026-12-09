# Scenario 1 — Audit Log Clearing

## Objective

Detect when the Windows Security event log is cleared — a common
anti-forensics technique used post-compromise to destroy evidence.

## MITRE ATT\&CK

Tactic:    Defense Evasion
Technique: T1070 — Indicator Removal: Clear Windows Event Logs

## Attack Simulation

Command run in elevated PowerShell on the Windows endpoint:
wevtutil cl Security

## Expected Event ID

1102 — "The audit log was cleared"
Source: Microsoft-Windows-Eventlog / Security channel

## Sigma Rule

title: Windows Security Audit Log Cleared
id: f6e5e1a0-3c4b-4f8e-9d2a-7b1c6e8f0a3d
status: experimental
description: >
Detects clearing of the Windows Security event log via EID 1102.
Common post-compromise anti-forensics step to destroy authentication
and process execution history.
references:
- https://attack.mitre.org/techniques/T1070/
logsource:
product: windows
service: security
detection:
selection:
EventID: 1102
condition: selection
falsepositives:
- Legitimate log rotation by a sysadmin (verify SubjectUserName
against authorized admin list and check for a change request)
level: high
tags:
- attack.t1070
- attack.defense\_evasion

## SIEM Alert — Key Fields

|Field|Value|
|-|-|
|Timestamp|2026-05-28T05:39:48.278Z|
|Hostname|DESKTOP-RCE65JQ|
|Agent|wazuh-win (ID: 001)|
|Event ID|1102|
|Subject User|Infinity|
|Logon ID|0x7D1F2|
|Wazuh Rule ID|63103 (level 5)|
|Rule Groups|windows, windows\_logs, log\_clearing\_auditlog|
|MITRE Technique|T1070 — Indicator Removal|

## Triage Verdict

TRUE POSITIVE — High Priority

Rationale:

* EID 1102 has no legitimate automated cause in a standard workstation
* SubjectUserName "Infinity" is an interactive user account, not a
service or scheduled task
* No maintenance window or change request on record
* Log clearing destroys prior authentication history — escalate
immediately and preserve this alert as the earliest known artifact

## Investigative Notes

Logon ID 0x7D1F2 can be cross-referenced against EID 4624 to
reconstruct exactly when the session that cleared the log was
established — useful for building a full attack timeline.



Debugging
Why the custom rule didn't fire at first?



The initial custom rule chained from the wrong parent:



```xml

<if\_sid>60009</if\_sid>

```



Event 1102 is matched by Wazuh's built-in rule `63103`, not `60009`. In Wazuh,

`<if\_sid>` means a rule is only evaluated if the named parent rule already

matched the event. Because `60009` never fired for this event, the custom rule

was never evaluated — no error, no warning, just silence. The alert fell through

to the stock rule `63103` at level 5.



Fix: chain from the rule that actually fires.



```xml

<if\_sid>63103</if\_sid>

```



Verified by reading the raw event JSON (`rule.id: 63103`) and confirming the

custom rule fired at level 12 after the change.



\*\*Lesson:\*\* a Wazuh custom rule silently does nothing if its `if\_sid` parent

isn't in the event's matching chain. This is the most common cause of a rule

that "doesn't fire."

## Note: severity override, not new detection



Wazuh already ships a 1102 detection (`63103`) at level 5 (informational). This

custom rule does not add detection — it overrides severity and tagging. Clearing

the Security audit log is a recognised anti-forensics step (T1070.001), so in

this environment it is escalated from level 5 to level 12 (High). This is a

deliberate tuning decision: the vendor default severity was too low for the

threat model here.

