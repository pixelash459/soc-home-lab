# Wazuh incident reports

Six retrospective incident reports cover seven Wazuh rules that fired during controlled exercises on 4 December 2026. The reports count separate triage questions. IR-01 and IR-02 follow the same SSH activity, and IR-03 and IR-04 examine related account and file changes.

| Report | Review | Host | Wazuh rules |
| --- | --- | --- | --- |
| [IR-01](01-ssh-failures.md) | Repeated SSH failures from the VMware host | `agent1` | 100100 / 100101 |
| [IR-02](02-ssh-success.md) | Successful SSH login after repeated failures | `agent1` | 100102 |
| [IR-03](03-account-creation.md) | A new interactive Linux account | `agent1` | 100110 |
| [IR-04](04-passwd-change.md) | File integrity change to /etc/passwd | `agent1` | 100120 |
| [IR-05](05-account-discovery.md) | Account discovery launched by the Wazuh agent | `endpoint1` | 100202 |
| [IR-06](06-encoded-powershell.md) | Encoded PowerShell followed by a discovery alert | `endpoint1` | 100200 |

## Reading the evidence

The reports use the timestamps printed in the manager excerpts unless a table explicitly uses the dashboard clock. For example, the SSH alert at 05:48 on the manager appears at 11:18 in the dashboard. Compare alert identifiers and hostnames before matching rows across views.

Wazuh levels are alert priorities. Each decision is a retrospective assessment of a lab exercise. Recommended response steps are not claims of production containment or ticket closure.

[Manager excerpts and validation counts](../evidence/sample-alerts.md) · [Lab overview](../README.md) · [Separate Microsoft Sentinel triage cases](https://github.com/pixelash459/azure-sentinel-lab)
