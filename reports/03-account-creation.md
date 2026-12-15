# IR-03 · A new interactive Linux account

4 December 2026 · `agent1` · Wazuh 100110 · Level 10 · MITRE ATT&CK T1136

**Decision.** The account matches the lab exercise. The retained evidence proves creation but leaves the creator, privileges and cleanup status unresolved.

## Account review

Manager alert `1796363280.1337626` arrived at 05:48:00. The underlying `useradd[11564]` record at 05:47:59 supplies the following fields.

| Field | Value | Why it matters |
| --- | --- | --- |
| Name | `labtest` | Identifies the new account, not the person who created it. |
| UID / primary GID | 1001 / 1001 | Neither field identifies supplementary groups or sudo rights. |
| Home and shell | `/home/labtest` and `/bin/bash` | An interactive shell was configured. The record does not show a login by this account. |

## Related activity

The [SSH acceptance](02-ssh-success.md) has the same second-level timestamp. Separate process IDs and the lack of audit-session data prevent attribution. A [file integrity alert](04-passwd-change.md) followed 28 seconds after the account alert.

For an unplanned creation, check the change request, audit identity, group membership and subsequent sign-ins. Confirm removal of temporary accounts against a later inventory. No deletion record is retained here.

## Evidence

[Manager excerpt · 100110](../evidence/sample-alerts.md#alert-100110) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

The events list behind the SSH detail panel places the account alert alongside the successful login.

![The events list behind the SSH detail panel places the account alert alongside the successful login.](../evidence/screenshots/04-bruteforce-correlation-detail.png)
