# Home SOC Lab

A personal security operations lab environment built to develop practical SIEM, log analysis, and detection engineering skills outside of work.

## Architecture
- **SIEM:** Splunk (local install, free tier)
- **Endpoint:** Windows 10 VM with Sysmon
- **Log Sources:** Windows Security Events, Sysmon, PowerShell operational logs

## Contents
| File | Description |
|---|---|
| [setup.md](setup.md) | Full lab setup, detection rules, simulated scenarios, and dashboards |

## Detection Rules Included
- Failed authentication / brute force detection
- Encoded PowerShell command execution
- Office application spawning child processes (macro/phishing indicator)

## Purpose
Built to bridge the gap between theoretical knowledge and practical SOC analyst skills — ingesting real logs, writing detection logic, and investigating simulated attack scenarios against live telemetry.
