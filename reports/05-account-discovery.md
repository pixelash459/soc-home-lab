# IR-05 · Account discovery launched by the Wazuh agent

4 December 2026 · `endpoint1` · Wazuh 100202 · Level 10 · MITRE ATT&CK T1087 · T1069

**Decision.** The sampled command matches the rule. Its parent process suggests routine agent activity. I would classify this event as likely benign and review the remaining matches individually.

## Process evidence

At 08:04:44, manager alert `1796371484.3889004` preserved a Sysmon process creation event.

| Field | Observed value |
| --- | --- |
| Parent | `C:\Program Files (x86)\ossec-agent\wazuh-agent.exe` |
| Child | `C:\Windows\SysWOW64\net.exe` |
| Command line | `net user` |
| Security context | `NT AUTHORITY\SYSTEM` |

The command lists accounts. The specific sample does not demonstrate group enumeration or any account modification. The parent and security context are stronger evidence of agent activity than the executable name alone.

## Follow-up on 15 December 2026

I compared the Sysmon record with the Windows 11 CIS policy shipped in Wazuh 4.14.11, the version listed for endpoint1. Two checks use the observed command to inspect local account names.

| Policy check | CIS control | What the check evaluates |
| --- | --- | --- |
| [26011](https://github.com/wazuh/wazuh/blob/8305693956b88042917970c8d22b1277d41865cf/ruleset/sca/windows/cis_win11_enterprise.yml#L307-L325) | 2.3.1.4 | Whether the built-in administrator account has been renamed |
| [26012](https://github.com/wazuh/wazuh/blob/8305693956b88042917970c8d22b1277d41865cf/ruleset/sca/windows/cis_win11_enterprise.yml#L327-L344) | 2.3.1.5 | Whether the built-in guest account has been renamed |

This provides a plausible explanation for the agent-launched process. The saved Sysmon record lacks a scan identifier, and the retained evidence does not include a matching policy execution log for that timestamp. The account in the event is the child process security context. No separate parent-user field appears in the excerpt.

## Tuning decision

Of eight rule 100202 hits, one retained excerpt includes the agent parent and SYSTEM context. Seven lack sufficient process context here. The [later alert near PowerShell](06-encoded-powershell.md) cannot be attributed to an interactive user from timing alone.

I kept the alert active. To classify future hits, compare the process record with the endpoint's SCA history and retain the corresponding scan timestamp, policy ID and user context. Record confirmed routine checks, interactive activity and unresolved events separately. There is no measured before-and-after reduction.

## Evidence

[Manager excerpt · 100202](../evidence/sample-alerts.md#alert-100202) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

The dashboard shows repeated matches. The agent parent is documented only in the linked Sysmon excerpt.

![The dashboard shows repeated matches. The agent parent is documented only in the linked Sysmon excerpt.](../evidence/screenshots/03-custom-detections-firing.png)
