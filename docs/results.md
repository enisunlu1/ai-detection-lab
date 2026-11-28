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

## Known tuning issue (open)

`net user` starts `net.exe`, which starts `net1.exe`. Both process events match the discovery rule, so **two** `net` commands already reach the burst threshold of four. Options: count distinct commands instead of events, or skip `net1.exe` when its parent is `net.exe`. Left as is for now, because it is a good test case for the triage agent: the burst is real, but its severity is overstated.

## Known false positive (open, found 2026-11-29)

At startup the Wazuh agent runs `net user` as the machine account (`WS01$`, parent `wazuh-agent.exe`). With the `net1.exe` double count above, that alone fires the discovery burst (100133). Fix: exclude the agent's process tree and machine accounts (`subjectUserName` ending in `$`) from 100130-100133. Found by the harder triage dataset ([triage results](triage-results.md#set-2-a-harder-dataset-run-2026-11-29)).
