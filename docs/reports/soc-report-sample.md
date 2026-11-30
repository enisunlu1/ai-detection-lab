# SOC report

Period: 2026-11-28 to 2026-11-29 · alerts: 58 · hosts: 1 · rules fired: 11

## Summary

The overall volume of alerts was 58, with 38 being escalated and 11 being closed as benign. The most noise was caused by rule 100100, which fired 21 alerts. To reduce noise, consider tuning rule 100100 by adjusting its sensitivity, as it has a high number of benign alerts (8) and a relatively low level (5).

*Summary written by `llama3.2:3b`; every number in it was checked against the tables below.*

## Triage outcome

| Escalated (true positive) | Closed as benign | Needs review | Not triaged | Injection flags |
|---|---|---|---|---|
| 38 | 11 | 9 | 0 | 8 |

## Alerts by rule

| Rule | Example description | Level | ATT&CK | Alerts | TP | Benign | Review |
|---|---|---|---|---|---|---|---|
| 100100 | Windows logon failure for user j.smith | 5 | T1110 | 21 | 10 | 8 | 3 |
| 100150 | Scheduled task created from the command line by user01 | 8 | T1053.005 | 9 | 5 | 0 | 4 |
| 100131 | Discovery command: "C:\WINDOWS\system32\net.exe" localgroup | 3 | T1087.001 | 8 | 7 | 1 | 0 |
| 100130 | Discovery command: C:\Windows\System32\whoami.exe | 3 | T1082, T1033 | 4 | 2 | 1 | 1 |
| 100140 | certutil used to decode/encode/download: "C:\WINDOWS\system32\certutil.exe" -f -encode C:\ | 10 | T1140, T1105 | 4 | 4 | 0 | 0 |
| 100160 | Run key persistence added with reg.exe by user01 | 8 | T1547.001 | 4 | 3 | 0 | 1 |
| 100132 | Discovery command: ipconfig /all | 3 | T1016 | 3 | 2 | 1 | 0 |
| 100133 | Burst of discovery commands by user01 (4+ in 5 minutes) | 10 | T1082, T1087.001 | 2 | 2 | 0 | 0 |
| 100101 | Possible brute force: 5+ failed logons for labfakeuser within 2 minutes | 10 | T1110 | 1 | 1 | 0 | 0 |
| 100120 | PowerShell started with an encoded command | 8 | T1059.001, T1027 | 1 | 1 | 0 | 0 |
| 100102 | Possible password spray: failed logons for 5+ different accounts from 127.0.0.1 within 5 m | 12 | T1110.003 | 1 | 1 | 0 | 0 |

## Tuning suggestions

- **100100**: 8 of 21 alerts closed as benign. The benign alerts do not share a parent process; review the rule's threshold or scope.

Suggestions only. A human decides and changes the rule through a reviewed pull request.
