# Lab results

Wazuh 4.14.11 (Docker, single node), Windows 11 agent on the same PC. Each run uses `simulations/Invoke-LabSimulation.ps1`.

## Run 2026-11-28

| Scenario | Expected rule(s) | Fired | Alerts |
|---|---|---|---|
| bruteforce (6 failed logons) | 100100, 100101 | ✅ | 5 × 100100, 1 × 100101 |
| localadmin (needs admin) | 100110 | ✅ | 1 |
| encodedps | 100120 | ✅ | 1 |
| discovery (5 commands) | 100130-100133 | ✅ | 6 base + 1 burst |
| certutil (encode + decode) | 100140 | ✅ | 2 |
| schtask (create + delete) | 100150 | ✅ | 1 |
| runkey (add + delete) | 100160 | ✅ (after fix 1) | 1 |

Cleanup was checked after each run: no leftover scheduled task, Run value or temp user.

## What broke and what I changed

1. **Run key rule did not fire on the first run.** Wazuh's Windows eventchannel decoder keeps paths in `commandLine` with doubled backslashes (`HKCU\\Software\\...\\Run`). A pattern written for `\CurrentVersion\Run` never matches. Fix: `\\+` in the Wazuh regex. Rules that only anchor on a single backslash before the file name (`\\whoami\.exe$`) were not affected, which is why the others passed.
2. **Burst rule fired three times for one burst.** Wazuh's `frequency` keeps firing on every extra matching event inside the window. Fix: `ignore="300"` on rule 100133, one alert per user per 5 minutes.
3. **CI would have failed on the first push.** The current ATT&CK release split the *Defense Evasion* tactic into *Stealth* and *Defense Impairment*, and `sigma check` now rejects `attack.defense-evasion`. T1027 and T1140 are tagged `attack.stealth`.

## Tuning, fixed 2026-11-29

- **`net` counted twice.** `net user` starts `net.exe`, which starts `net1.exe`, and both matched, so two commands reached the burst threshold of four. Fix: discovery rules skip processes whose parent is `net.exe`. Re-test: 5 commands now give 5 alerts (was 7), and 4 distinct commands still fire the burst.
- **The Wazuh agent tripped its own rule.** At startup the agent runs `net user` as the machine account (parent `wazuh-agent.exe`), which alone fired the discovery burst. Found by the harder triage dataset ([set 2](triage-results.md#set-2-a-harder-dataset-run-2026-11-29)). Fix: same parent filter, extended to `wazuh-agent.exe`. Not re-tested live (restarting the agent needs admin rights).
- **New: password spray (100102).** One failed logon per account never reaches the per-account brute-force rule. Fires on the 5th different account from one source within 5 minutes; verified live and in triage set 3.
