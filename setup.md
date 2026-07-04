# Home SOC Lab – Splunk, Sysmon & Windows VM

## Overview
Built a home SOC environment to develop practical detection and log analysis skills outside of work. The lab replicates a basic SOC analyst workflow — ingesting logs, building detection rules, creating dashboards, and simulating attack scenarios to generate real telemetry to investigate.

The motivation was straightforward: reading about SIEM tools and actually using them to hunt through logs are completely different things. Building this lab gave me hands-on experience with the full detection engineering process.

## Environment
- **SIEM:** Splunk Free (local install)
- **Endpoint:** Windows 10 VM (VMware)
- **Log Enhancement:** Sysmon (System Monitor)
- **Host OS:** Windows

## Setup

### Sysmon
Sysmon was installed on the Windows VM to capture high-fidelity endpoint telemetry that Windows Event Logs alone don't provide — specifically process creation with full command lines, network connections, file creation, and registry modifications.

```powershell
sysmon -accepteula -i sysmonconfig.xml
```

Used the SwiftOnSecurity Sysmon config as a baseline — a widely used community config that provides solid coverage without excessive noise.

### Splunk
Splunk was installed locally and configured to ingest:
- Windows Security Event Logs (login events, account changes)
- Sysmon logs (process, network, file, registry)
- PowerShell operational logs

The Splunk Universal Forwarder was installed on the Windows VM to forward logs to the Splunk indexer in real time.

## Detection Rules Built

### Failed Login Attempts
Detects multiple failed authentication events for the same account within a short window — brute force indicator.

```splunk
index=windows EventCode=4625
| stats count by Account_Name, Source_Network_Address
| where count > 5
```

### Suspicious PowerShell Execution
Detects encoded PowerShell commands — commonly used by attackers to obfuscate malicious scripts.

```splunk
index=windows source="WinEventLog:Microsoft-Windows-PowerShell/Operational"
| search Message="*-EncodedCommand*" OR Message="*-enc *"
```

### New Process Created by Office Application
Detects Office applications spawning child processes — a common phishing/macro execution indicator.

```splunk
index=sysmon EventCode=1
| where ParentImage LIKE "%WINWORD.exe%" OR ParentImage LIKE "%EXCEL.exe%"
| table _time, Image, ParentImage, CommandLine, User
```

## Simulated Attack Scenarios
- **Brute force simulation:** Multiple failed RDP and local login attempts to trigger authentication alerts
- **PowerShell encoded command:** Ran encoded commands to trigger the obfuscation detection rule
- **Suspicious process spawning:** Manually launched cmd.exe from a test Office macro to simulate phishing payload execution

## Dashboards Built
- Authentication overview — failed logins over time, top targeted accounts, source IPs
- Process activity — top processes, unusual parent-child relationships
- Network connections — outbound connections from endpoints, unusual ports

## Key Takeaways
- Sysmon dramatically improves the quality of endpoint telemetry — native Windows logs alone miss significant attacker activity
- Building detection rules yourself forces you to understand what normal looks like before you can define what abnormal is
- False positives are a real challenge — tuning rules to reduce noise without missing genuine threats is an ongoing process
- The SwiftOnSecurity Sysmon config is a solid starting point but every environment needs tuning for its own baseline

## MITRE ATT&CK Coverage
| Technique | ID | Detection |
|---|---|---|
| Brute Force | T1110 | Failed login detection |
| PowerShell | T1059.001 | Encoded command detection |
| Phishing: Spearphishing Attachment | T1566.001 | Office process spawning |
| Valid Accounts | T1078 | Authentication anomaly detection |
