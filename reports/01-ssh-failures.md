# IR-01 · Repeated SSH failures from the VMware host

4 December 2026 · `agent1` · Wazuh 100100 / 100101 · Level 10 / 12 · MITRE ATT&CK T1110

**Decision.** Treat the failures as an expected lab test and investigate whether any login succeeded. The two threshold alerts belong to the same burst.

## What triggered the review

At 05:44:38 on 4 December, the manager recorded alert `1796363078.1330187`. The sshd line names user `agent1`, source `192.168.236.1` and source port `54868`. The network diagram identifies that IP as the VMware host used for testing.

| Check | Finding |
| --- | --- |
| Did failures repeat? | The validation log counts one match each for the six-failure and ten-failure rules. |
| How many attempts were there? | The higher threshold was met. The retained excerpt contains one failure line, so an exact count cannot be reconstructed. The thresholds overlap and must not be added together. |
| Was access gained? | The failure event alone cannot answer that. The later acceptance from this source warranted a separate [session review](02-ssh-success.md). |

## Response

The test origin was expected. In an unplanned case, check whether the address represents multiple users behind NAT and look for successful sessions before deciding whether to restrict it. The saved evidence shows no blocking action.

## Evidence

[Manager excerpt · 100101 / 100102](../evidence/sample-alerts.md#alert-100101) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

The later login detail shows the same source IP. The failure excerpt is in the manager log.

![The later login detail shows the same source IP. The failure excerpt is in the manager log.](../evidence/screenshots/04-bruteforce-correlation-detail.png)
