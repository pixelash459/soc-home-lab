# IR-04 · File integrity change to /etc/passwd

4 December 2026 · `agent1` · Wazuh 100120 · Level 12 · MITRE ATT&CK T1098

**Decision.** The timing is consistent with the expected account change. Without a file diff or writer identity, the change cannot be attributed conclusively to that operation.

## Evidence and interpretation

At 05:48:28, syscheck alert `1796363308.1348858` named `/etc/passwd`. It followed the [new-account alert](03-account-creation.md) by 28 seconds on the manager clock.

| Observation | Interpretation |
| --- | --- |
| Size and content hashes changed | The file contents changed. The excerpt lists MD5, SHA-1 and SHA-256 as changed attributes but omits their values. |
| Inode and modification time changed | A replacement file is possible. These attributes cannot identify a writer. |
| Six hits for rule 100120 | The rule covers multiple authentication files. Only one retained excerpt identifies this particular path. |

## Response

For a production review, compare a protected before-and-after copy with the approved account change. Check UID, shell and account additions, then identify the writer from audit records. A blanket restore could undo legitimate changes. No rollback or independent baseline check is documented for this exercise.

## Evidence

[Manager excerpt · 100120](../evidence/sample-alerts.md#alert-100120) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

Several level-12 file integrity alerts are visible. The manager excerpt identifies the specific file.

![Several level-12 file integrity alerts are visible. The manager excerpt identifies the specific file.](../evidence/screenshots/03-custom-detections-firing.png)
