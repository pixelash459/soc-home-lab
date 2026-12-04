# Validation Evidence — Alerts Fired

Each custom rule was validated by simulating the corresponding attacker
behaviour against a monitored endpoint and confirming the alert fired on the
Wazuh manager (`/var/ossec/logs/alerts/alerts.log`). Samples below are
copied from the live manager and lightly trimmed for readability. Lab IPs are
private (RFC1918); `192.168.236.1` is the VMware host used as the attacker
origin.

| Rule | Detection | Times fired | Status |
|------|-----------|:-----------:|--------|
| 100100 | SSH brute force (6+ fails / 2 min, same src) | 1 | ✅ validated |
| 100101 | SSH brute force (10+ fails / 3 min, same src) | 1 | ✅ validated |
| 100102 | Successful login from a host that just brute-forced | 1 | ✅ validated |
| 100110 | New Linux user account created | 1 | ✅ validated |
| 100120 | Critical auth file modified (`/etc/passwd` etc.) | 6 | ✅ validated |
| 100121 | Critical auth file deleted | 0 | authored (trigger is destructive — not run) |
| 100200 | Encoded PowerShell (`-enc`) execution | 1 | ✅ validated |
| 100201 | LSASS access — credential dumping | 0 | authored (blocked by LSA Protection — see note) |
| 100202 | Account/group discovery via `net.exe` | 8 | ✅ validated |

**7 of 9 rules validated with live alerts.** The two not fired:
- **100121** (auth-file *delete*): trigger is destructive (`rm /etc/passwd`), so it is left
  authored rather than run.
- **100201** (LSASS access): triggering it on the Windows endpoint returned
  `OpenProcess ... Win32Error=5 (access denied)` **even from an elevated session with
  `SeDebugPrivilege` enabled** — because **LSA Protection (RunAsPPL) is enabled** on the
  endpoint, which blocks user-mode read handles to `lsass`. That's a *positive* security
  finding: the host is hardened against credential dumping. (The rule remains valid and
  would fire on a Sysmon EID 10 event if ProcessAccess logging were added to the Sysmon
  config and PPL were bypassed by a kernel-level technique.)

---

## 100101 / 100102 — SSH brute force then successful login (T1110 → T1078)

The correlation chain worked as designed: ≥10 failed passwords from one source
within 3 minutes fired 100101, and the subsequent *successful* login from that
same source escalated to 100102 (level 13) — a high-fidelity "the brute force
worked" signal.

```
** Alert 1796363078.1330187: mail  - lab,soc,authentication_failures,attack,
2026 Dec 04 05:44:38 (agent1) any->journald
Rule: 100101 (level 12) -> 'Lab: SSH brute force - 10+ failed logins/3min from same source'
Src IP: 192.168.236.1
User: agent1
Dec 04 05:44:38 agent1 sshd[11477]: Failed password for agent1 from 192.168.236.1 port 54868 ssh2

** Alert 1796363280.1335014: mail  - lab,soc,authentication_success,attack,
2026 Dec 04 05:48:00 (agent1) any->journald
Rule: 100102 (level 13) -> 'Lab: Successful login from host that just brute-forced SSH'
Src IP: 192.168.236.1
User: agent1
Dec 04 05:47:59 agent1 sshd[11487]: Accepted password for agent1 from 192.168.236.1 port 54810 ssh2
```

## 100110 — New user account created (T1136)

```
** Alert 1796363280.1337626: - lab,soc,account_manipulation,attack,
2026 Dec 04 05:48:00 (agent1) any->journald
Rule: 100110 (level 10) -> 'Lab: New user account created on agent1'
User: labtest
Dec 04 05:47:59 agent1 useradd[11564]: new user: name=labtest, UID=1001, GID=1001, home=/home/labtest, shell=/bin/bash
```

## 100120 — Critical auth file modified / FIM (T1098)

File Integrity Monitoring caught the change to `/etc/passwd`, reporting the
changed attributes and before/after hashes.

```
** Alert 1796363308.1348858: mail  - lab,soc,syscheck,attack,
2026 Dec 04 05:48:28 (agent1) any->syscheck
Rule: 100120 (level 12) -> 'Lab: Critical auth file modified on agent1'
File '/etc/passwd' modified
Changed attributes: size,inode,mtime,md5,sha1,sha256
```

## 100202 — Account/group discovery via net.exe (T1087/T1069)

Full Sysmon process-creation context — image, command line, hashes, and the
full parent-process chain — surfaced in the alert.

```
** Alert 1796371484.3889004: - lab,soc,windows,sysmon,attack,
2026 Dec 04 08:04:44 (endpoint1) any->EventChannel
Rule: 100202 (level 10) -> 'Lab: Account/group discovery via net.exe on endpoint1'
  channel:        Microsoft-Windows-Sysmon/Operational  (EventID 1 - Process Create)
  computer:       ENDPOINT1
  Image:          C:\Windows\SysWOW64\net.exe
  CommandLine:    net user
  User:           NT AUTHORITY\SYSTEM
  Hashes:         MD5=D4E7A009D386934803364C2D69ED465B
                  SHA256=E7A3A04DB13F7D5E65DB45DBED99B80C9AD9907BEEBA3416E2E5428E1EFB791E
  ParentImage:    C:\Program Files (x86)\ossec-agent\wazuh-agent.exe
```

---

## Dashboard Screenshots

Captured live from the Wazuh dashboard. See [`screenshots/`](screenshots/)
for the full set and captions.

**All custom detections firing** (`rule.groups:soc` → 14 hits across `agent1`
and `endpoint1`):

![Custom detections firing](screenshots/03-custom-detections-firing.png)

**Brute-force correlation alert (100102) detail** — source IP, raw sshd log,
and MITRE mapping (T1078, T1110):

![Brute-force correlation detail](screenshots/04-bruteforce-correlation-detail.png)

**Threat Hunting dashboard** — Top 10 MITRE ATT&CK techniques and alerts per agent:

![Threat Hunting dashboard](screenshots/02-threat-hunting-mitre.png)

**Overview** — 3 active agents and 24h alert severity breakdown:

![Overview](screenshots/01-dashboard-overview.png)
