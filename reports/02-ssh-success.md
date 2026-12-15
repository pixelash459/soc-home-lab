# IR-02 · Successful SSH login after repeated failures

4 December 2026 · `agent1` · Wazuh 100102 · Level 13 · MITRE ATT&CK T1078 · T1110

**Decision.** The login succeeded during a controlled test. The timing warrants escalation in a real environment, but the record cannot establish how the password was obtained.

## Timeline

| Manager or source time | Evidence |
| --- | --- |
| 05:44:38 | Rule 100101 recorded a failed login for `agent1` from `192.168.236.1`. See the [failure report](01-ssh-failures.md). |
| 05:47:59 | sshd process 11487 accepted a password for the same user from port 54810 on that IP. |
| 05:48:00 | Wazuh raised alert `1796363280.1335014`. The dashboard document ID matches the manager excerpt. |

## Correlation and response

The successful authentication came 3 minutes 21 seconds after the saved failure. The XML for 100102 checks an earlier **100100** match and the same source IP. The 100101 line supplies context. The success rule does not require an identical username, although these two records have one.

A new account appeared in the same second. I compared the [account record](03-account-creation.md) with the login. Neither excerpt provides a session identifier linking the two actions. For an unexpected login, verify the session owner and review privileged activity before deciding whether to terminate the session.

## Evidence

[Manager excerpt · 100101 / 100102](../evidence/sample-alerts.md#alert-100101) · [Rule definitions](../detections/lab_rules.xml) · [All reports](README.md)

The source IP, accepted sshd record, alert ID and Wazuh level appear together in the document details.

![The source IP, accepted sshd record, alert ID and Wazuh level appear together in the document details.](../evidence/screenshots/04-bruteforce-correlation-detail.png)
