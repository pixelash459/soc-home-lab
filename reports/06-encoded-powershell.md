# IR-06 · Encoded PowerShell followed by a discovery alert

4 December 2026 · `endpoint1` · Wazuh 100200 · Level 12 · MITRE ATT&CK T1059.001 · T1027

**Decision.** The dashboard confirms the encoded PowerShell rule fired during validation. A second alert appeared on the same host within a tenth of a second. The screenshot cannot establish a process chain or the contents of the command.

## Dashboard timeline

| Displayed time on 4 December | Rule | Finding |
| --- | --- | --- |
| 18:10:46.169 | 100200 | Encoded PowerShell execution on `endpoint1`, level 12 |
| 18:10:46.265 | 100202 | Account or group discovery on `endpoint1`, level 10 |

The events are 96 milliseconds apart. The [discovery report](05-account-discovery.md) documents a separate agent-launched process, so attributing every discovery alert to the PowerShell session would be unsafe.

## Evidence gap and response

This case rests on the dashboard rows and the validation tally. No raw 100200 process record is included. For an unexpected alert, preserve the command line, user, parent and process GUIDs from Sysmon. Compare the discovery process's parent GUID with the PowerShell GUID before asserting a relationship. Escalate unexplained activity for review. No payload verdict or containment action is claimed.

## Evidence

[Validation tally](../evidence/sample-alerts.md) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

The first two rows show both rules, their timestamps, endpoint and severity levels.

![The first two rows show both rules, their timestamps, endpoint and severity levels.](../evidence/screenshots/03-custom-detections-firing.png)
