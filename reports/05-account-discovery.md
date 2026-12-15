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

## Tuning decision

The validation table records eight hits. Only one retained event includes the parent chain. I would verify the agent task schedule and compare the binary hash with a trusted baseline before narrowing the alert. Keep interactive or unfamiliar parent processes visible. The later hit near [encoded PowerShell](06-encoded-powershell.md) has no documented parent in the screenshot.

## Evidence

[Manager excerpt · 100202](../evidence/sample-alerts.md#alert-100202) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

The dashboard shows repeated matches. The agent parent is documented only in the linked Sysmon excerpt.

![The dashboard shows repeated matches. The agent parent is documented only in the linked Sysmon excerpt.](../evidence/screenshots/03-custom-detections-firing.png)
