# Splunk BOTSv3 Dataset Threat Hunting & Incident Report

## Executive Summary
* **Dataset Analyzed:** Splunk Boss of the SOC v3 (BOTSv3)
* **Total Events Indexed:** 2,083,056 events
* **Key Findings:** Identified three distinct attack stages across Windows endpoints and AWS cloud infrastructure:
  1. **Brute-Force / Failed Windows Logins** (Windows Event ID 4625)
  2. **Obfuscated & Encoded PowerShell Execution** (Sysmon Process Creation)
  3. **AWS CloudTrail IAM Privilege Escalation**

---

## Incident 1: Windows Brute-Force / Failed Logon Attempts
* **Summary of Alert:** Detected rapid failed logon attempts targeting Symantec Endpoint Protection Manager (`SEPM`).
* **Date & Time of Activity:** August 20, 2018, at 09:29:43 AM (Log timestamp `14:5x.000`)
* **Affected Host:** `SEPM` (Symantec Endpoint Protection Manager)
* **Log Source:** `WinEventLog:Security` (Event ID `4625`)
* **MITRE ATT&CK:** T1110 (Brute Force)
* **Investigation Steps:**
  1. Filtered Windows Security logs for `EventCode=4625` and sorted chronologically to identify burst authentication failures.
  2. Observed multiple failed logon attempts recorded within the exact same second against `SEPM`.
* **Containment Recommendation:** Enable account lockout policies after 5 failed attempts, enforce MFA on administrative consoles, and block offending source IPs at the firewall.

---

## Incident 2: Obfuscated & Encoded PowerShell Execution
* **Summary of Alert:** Detected 15 matches of obfuscated/Base64-encoded PowerShell commands executing across internal workstations.
* **Timeframe:** `15:30:59` to `17:27:15` (Key execution observed at `16:58:40`)
* **Affected Hosts:** `BSTOLL-L`, `FYODOR-L`, `ABUNGST-L`
* **Compromised / Associated Users:** Bud Stoll (`bstoll`), Fyodor Malteskesko, Al Bungstein (`abungst`)
* **Log Source:** Sysmon Process Creation (`EventCode=1`)
* **MITRE ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell), T1027 (Obfuscated Files or Information)
* **Investigation Steps:**
  1. Queried Sysmon Event ID 1 for `powershell.exe` containing `-enc` / `-EncodedCommand` flags (`Total Matches: 15`).
  2. Extracted and decoded the Base64 payloads to reveal secondary payload staging (`1:411 / 02:13`).
* **Containment Recommendation:** Isolate `BSTOLL-L`, `FYODOR-L`, and `ABUNGST-L` via EDR; enforce Constrained Language Mode for PowerShell; reset credentials for all three affected users.

---

## Incident 3: AWS CloudTrail API (IAM Privilege Escalation)
* **Summary of Alert:** Unauthorized AWS IAM API calls attempting to elevate account permissions.
* **Log Source:** `aws:cloudtrail`
* **MITRE ATT&CK:** T1098 (Account Manipulation)
* **Investigation Steps:**
  1. Filtered CloudTrail events for IAM policy modifications (`AttachUserPolicy`, `PutUserPolicy`, `CreateAccessKey`).
  2. Identified anomalous API calls originating outside approved corporate IP ranges.
* **Containment Recommendation:** Revoke compromised AWS access keys immediately, detach unauthorized IAM policies, and enforce SCPs (Service Control Policies) restricting IAM changes.
