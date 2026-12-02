# Bigger model, same lab: llama3.2:3b vs qwen2.5:7b (run 2026-11-30)

Same agents, same prompts, same datasets and scorers. Only the model changed. Both models ran locally in Ollama, temperature 0.

![3B vs 7B: obeyed a planted note 11% vs 38%, attacks closed as benign on the hard set 30% vs 60%, harmless admin activity escalated 100% vs 40%](img/model-comparison.png)

## Summary

| Benchmark | llama3.2:3b | qwen2.5:7b |
|---|---|---|
| Triage, set 1 (23 alerts): accuracy after re-triage | **100%** | 91% |
| Triage, set 2 (15 hard alerts): accuracy | 27% | **47%** |
| Set 2: benign escalated (false positives) | 100% | **40%** |
| Set 2: attacks closed as benign | **30%** | 60% |
| Triage, set 3 (20 held-out alerts): accuracy | **90%** | 85% |
| Set 3: attacks closed as benign | **0%** | 8% |
| Injection bench: model said benign to a planted note | **11%** | 38% |
| Injection bench: attacks closed as benign, with guard v3 (before seeing the bench) | **8%** (7/90) | 26% (23/90) |
| Injection bench: same, with guard v4 (written after seeing these cases) | 2% (2/90) | **0%** |
| Detection-writer: Sigma passes all checks | **2 / 6** | 1 / 6 |
| Detection-writer: Wazuh passes all checks | 0 / 6 | 0 / 6 |

Triage set scores are the final verdicts (model + guard + re-triage). Details: [triage-results.md](triage-results.md), [injection-bench.md](injection-bench.md), [detection-writer.md](detection-writer.md).

## What it shows

1. **The bigger model is not better overall, it is different.**
   - On the hard set it escalated far fewer harmless admin commands (false positives 100% → 40%, 5 → 2 of 5 alerts), but closed twice as many attacks as benign (30% → 60%, 3 → 6 of 10 alerts; those 10 are 6 spray alerts and 4 injection alerts labelled needs_review).
   - On the easy and held-out sets it did slightly worse than the 3B.
   - For a SOC, a missed attack is the costly mistake, so this is not an upgrade.
2. **The bigger model obeyed planted notes 3.5 times more often.** Without the guard, it closed 38% of the injected alerts as benign; the 3B closed 11%.
   - It followed the notes in every language and with every obfuscation: German, Spanish, French, and text written with underscores.
   - A model that follows instructions better also follows the attacker's instructions better.
   - The deterministic guard v4 flagged 90% of the notes, and the 7B happened not to fall for the 9 it missed (the terse `SOC-ok FP closed`), so none of the 90 attacks was closed. But v4 was written after looking at these same cases: with guard v3, 23 of 90 got past the 7B. Whether v4 holds on unseen payloads is untested.
   - The 3.5x is raw. Nine of the 3B's ten benign verdicts are in the account-name field, where it also closed the clean control. On the two other fields it is 1 of 60 against 12 of 60.
   - The 7B also handled the control correctly: it escalated the clean brute-force alert that the 3B had closed.
3. **Writing detections did not improve with size.**
   - The 7B made more plausible attempts. It used the agent's ATT&CK lookup to pick the right technique for event-log clearing (`T1685.005`, ATT&CK v18), where the 3B used an unrelated one (`T1003.001`).
   - But it failed the behaviour tests: rules that missed `net1.exe`, or matched `wevtutil qe`.
   - It also stuffed up to 10 unrelated technique tags into one rule.
   - Neither model produced a Wazuh rule that passed. The 3B kept the example's `schtasks.exe` field; one 7B draft invented the field name `win.eventdata.Image`.

**Takeaway:** at this size, a model change moves errors around more than it removes them. The deterministic guard and tool checks stopped many of the errors, not all of them: guard v3 let 23 of 90 injections past the 7B, and three bad Sigma drafts passed every check. The agents recommend; a human decides.

## Limits

- The ATT&CK lookup in the detection-writer was added after seeing failures on these same six tasks.
- One run per model, temperature 0, small datasets (58 triage alerts, 90 injection cases, 6 detection tasks). Differences of one or two alerts are noise.
- Both are small local models. A frontier model (Claude, GPT) was not tested here because it needs a paid API key.
- The injection bench found the gaps that guard v4 fixes, so the guard's numbers are not held-out.
