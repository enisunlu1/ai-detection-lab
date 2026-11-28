# From a commercial SIEM to Wazuh + Sigma

I have been actively using SIEM since 2022, mainly Logsign: creating alarms, tuning existing ones and building reports. This page maps those day-to-day concepts to the open tooling in this lab.

| Day-to-day SIEM work | In this lab |
|---|---|
| Log source onboarding / collectors | Wazuh agent + `ossec.conf` `<localfile>` / eventchannel config |
| Parsing / normalisation | Wazuh decoders (`win.eventdata.*` fields) |
| Correlation rule / alarm | Wazuh rule (`local_rules.xml`), written vendor-neutral first as **Sigma** |
| Threshold alarms ("N events in T minutes") | Wazuh `frequency` + `timeframe`, Sigma `correlation: event_count` |
| Alarm tuning / false-positive reduction | Exclusions in the rule + documented `falsepositives`; measured with simulations |
| Reporting | Wazuh dashboards + agent-written triage summaries |

## My notes

<!-- TODO (Enis): add 3-5 short, generic lessons from your SIEM work.
     Ideas: the noisiest alarm types you tuned and how; how you decided a threshold;
     what made a report useful for management.
     Keep it generic - no customer names, real rules, IPs or log samples from a past employer. -->
