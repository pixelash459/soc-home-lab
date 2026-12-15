# SOC Home Lab — Wazuh SIEM, Detection Engineering & Attack Validation

I built a Wazuh lab with three monitored endpoints and wrote nine custom rules mapped to MITRE ATT&CK. Seven rules generated live alerts. The [six incident reports](reports/) connect those alerts to the evidence behind each decision.

**Stack:** Wazuh 4.14 · Ubuntu 24.04 · Windows 11 Pro · Sysmon (SwiftOnSecurity) · pfSense · VMware · MITRE ATT&CK

---

## Incident reports

Six retrospective incident reports cover seven Wazuh rules that fired during controlled exercises on 4 December 2026. The reports count separate triage questions. IR-01 and IR-02 follow the same SSH activity, and IR-03 and IR-04 examine related account and file changes.

| Report | Review | Host | Wazuh rules |
| --- | --- | --- | --- |
| [IR-01](reports/01-ssh-failures.md) | Repeated SSH failures from the VMware host | `agent1` | 100100 / 100101 |
| [IR-02](reports/02-ssh-success.md) | Successful SSH login after repeated failures | `agent1` | 100102 |
| [IR-03](reports/03-account-creation.md) | A new interactive Linux account | `agent1` | 100110 |
| [IR-04](reports/04-passwd-change.md) | File integrity change to /etc/passwd | `agent1` | 100120 |
| [IR-05](reports/05-account-discovery.md) | Account discovery launched by the Wazuh agent | `endpoint1` | 100202 |
| [IR-06](reports/06-encoded-powershell.md) | Encoded PowerShell followed by a discovery alert | `endpoint1` | 100200 |

## Highlights

- **End-to-end SIEM pipeline** across 3 monitored agents — log collection
  (journald, Windows EventChannel), File Integrity Monitoring, Security
  Configuration Assessment (CIS benchmarks), and Sysmon process telemetry.
- **Detection-as-code:** 9 custom rules covering credential access, persistence,
  discovery, and defense evasion — authored in XML, mapped to MITRE ATT&CK
  techniques, and kept under version control.
- **Attack-validated:** detections proven with simulated SSH brute force +
  follow-on login, Linux account creation, auth-file tampering, and Windows
  `net.exe` recon — correlated alerts confirmed in `alerts.log`.
- **Real troubleshooting:** diagnosed a silently-broken Windows Sysmon
  EventChannel subscription by querying the agent's syscollector SQLite store
  from the manager, and restored full process-creation visibility.
- **Repeatable builds:** unattended Windows 11 provisioning (autounattend +
  scripted Sysmon/Wazuh install) so endpoints can be torn down and rebuilt.

---

## Screenshots & Evidence

Captured live from the Wazuh dashboard (`https://192.168.236.128`). Raw,
copy-pasted alert text is in
[`evidence/sample-alerts.md`](evidence/sample-alerts.md); full-size images and
captions in [`evidence/screenshots/`](evidence/screenshots/).

### 1. Custom detections firing (`rule.groups:soc`)

The dashboard lists 19 hits. The visible rows show encoded PowerShell, account discovery and Linux file changes. The [alert excerpts](evidence/sample-alerts.md) also cover SSH and account creation.

![Wazuh Events view filtered to the custom SOC rules, showing Lab: detections firing on agent1 and endpoint1](evidence/screenshots/03-custom-detections-firing.png)

### 2. Alert drill-down — SSH brute-force correlation (rule 100102)

Full document detail for the highest-fidelity detection: a successful login from
an IP that had just brute-forced SSH. Shows the attacker **source IP**, the raw
`sshd` log line, `rule.level 13`, and the **MITRE ATT&CK mapping** (`T1078`
Valid Accounts, `T1110` Brute Force) with its tactics.

![Wazuh document-details panel for rule 100102 showing source IP, raw sshd log, and MITRE ATT&CK fields](evidence/screenshots/04-bruteforce-correlation-detail.png)

### 3. Threat Hunting dashboard

Fleet-wide view: ~1,800 events, alert-level evolution over time, the **Top 10
MITRE ATT&CK techniques** observed (Valid Accounts, SSH, Password Guessing, …),
and alert volume per agent.

![Wazuh Threat Hunting dashboard with alert timeline and Top 10 MITRE ATT&CK donut chart](evidence/screenshots/02-threat-hunting-mitre.png)

### 4. Overview — fleet health

Agent summary (**3 active, 0 disconnected**) and the 24-hour alert severity
breakdown (Critical / High / Medium / Low).

![Wazuh Overview page showing 3 active agents and alert severity counts](evidence/screenshots/01-dashboard-overview.png)

---

## Architecture

```mermaid
flowchart TB
    subgraph host["VMware host / attacker origin (192.168.236.1)"]
        atk["Simulated attacker<br/>(SSH brute force, recon)"]
    end

    subgraph net["Segmented lab network — 192.168.236.0/24 (NAT)"]
        fw["pfSense firewall<br/>.131"]
        subgraph mgr["Wazuh Manager — server1 (.128)<br/>Ubuntu 24.04 · Wazuh 4.14"]
            analysisd["analysisd<br/>(decoders + rules)"]
            rules["lab_rules.xml<br/>9 custom detections"]
            alerts["alerts.log /<br/>Wazuh dashboard"]
        end
        a1["agent1 (.129)<br/>Ubuntu · journald + FIM"]
        a2["DietPi (001)<br/>Linux agent"]
        ep["endpoint1 (.130)<br/>Windows 11 Pro<br/>Sysmon + EventChannel"]
    end

    atk -->|SSH / recon| a1
    atk -.->|recon| ep
    a1 -->|agent events| analysisd
    a2 -->|agent events| analysisd
    ep -->|Sysmon + Security logs| analysisd
    analysisd --> rules --> alerts
    fw -.-> mgr
```

## Environment & Components

| Component | Role | Details |
|-----------|------|---------|
| **server1** (`.128`) | Wazuh **manager** / SIEM | Ubuntu 24.04.4 LTS, Wazuh v4.14.5 — analysisd, FIM, SCA, rule engine |
| **agent1** (`.129`) | Linux endpoint (agent 002) | Ubuntu, journald SSH logs + File Integrity Monitoring |
| **DietPi** (agent 001) | Linux endpoint | Lightweight always-on agent |
| **endpoint1** (`.130`) | Windows endpoint (agent 003) | Windows 11 Pro, Sysmon (SwiftOnSecurity config), Wazuh agent 4.14.11 |
| **pfSense** (`.131`) | Firewall / gateway | Network segmentation for the NAT lab |
| **VMware** | Hypervisor | Hosts all VMs; `192.168.236.1` used as attacker origin |

## Telemetry / Data Sources

- **Linux:** `journald` → SSH authentication events; **File Integrity
  Monitoring** on `/etc`, `/bin`, `/sbin`; **Security Configuration Assessment**.
- **Windows:** **Sysmon** Operational channel (process creation, network,
  image load, process access) forwarded via Wazuh shared `agent.conf`; plus
  the default Security / Application / System channels; CIS Windows 11 SCA.

---

## Detection Engineering

All rules live in [`detections/lab_rules.xml`](detections/lab_rules.xml) and are
pushed to the manager at `/var/ossec/etc/rules/lab_rules.xml`.

| Rule | Detection | MITRE ATT&CK | Technique |
|:----:|-----------|:------------:|-----------|
| 100100 | SSH brute force — 6+ fails / 2 min, same source IP | T1110 | Brute Force |
| 100101 | SSH brute force — 10+ fails / 3 min, same source IP | T1110 | Brute Force |
| 100102 | Successful login from a host that just brute-forced (escalation) | T1078, T1110 | Valid Accounts |
| 100110 | New Linux user account created | T1136 | Create Account |
| 100120 | Critical auth file **modified** (`/etc/passwd\|shadow\|sudoers\|group`) | T1098 | Account Manipulation |
| 100121 | Critical auth file **deleted** | T1098 | Account Manipulation |
| 100200 | Encoded PowerShell (`powershell … -enc`) | T1059.001, T1027 | PowerShell / Obfuscation |
| 100201 | LSASS process access — possible credential dumping | T1003.001 | LSASS Memory |
| 100202 | Account/group discovery via `net.exe user` | T1087, T1069 | Account/Group Discovery |

**Design notes**

- **Correlation, not just matching.** The SSH rules use `frequency` +
  `timeframe` + `<same_source_ip/>` so a single failed password doesn't alert —
  only a *pattern* does. Rule 100102 then chains off 100100 (`if_matched_sid`)
  to flag a successful login from an IP that was *just* brute-forcing, which is
  the signal that actually matters.
- **MITRE-mapped** so detections speak the language of a real SOC and can be
  tracked for ATT&CK coverage.
- **Tuned severity** (levels 10–14): recon is noisy/low, credential dumping
  (LSASS) is critical.

[Alert excerpts](evidence/sample-alerts.md) document **7 of 9 rules validated live**. File deletion was left untested to protect the guest. The LSASS access test returned access denied. The retained record does not establish which control denied access.

---

## Notable Engineering Challenges Solved

These are the parts that turned "follow a tutorial" into real operations work:

1. **Broken Windows Sysmon pipeline — diagnosed from the manager side.**
   Sysmon was installed and running on the endpoint, yet no Sysmon alerts
   appeared. Rather than guess, I queried the agent's **syscollector SQLite
   database** (`/var/ossec/queue/db/003.db`) from the manager and confirmed the
   `Sysmon64` service was `RUNNING`. The real gap was that the shared
   `agent.conf` had reverted to its empty default, so the agent never
   subscribed to the `Microsoft-Windows-Sysmon/Operational` channel. Re-adding
   the OS-scoped eventchannel block restored **400+ Sysmon events** and the
   custom detections began firing.

2. **Verifying telemetry when base rules are silent.** Wazuh's base Sysmon
   rules (e.g. `61603`, process-create) are **level 0** and never reach
   `alerts.log`. To prove events were actually flowing I temporarily promoted
   one with a level-3 test rule, confirmed hits, then removed it — a clean,
   reversible verification method.

3. **Windows disk invisible in WinPE.** The unattended installer couldn't see
   an LSI SCSI disk; switching the virtual controller to **SATA AHCI** fixed
   detection and let the automated build complete.

4. **Wazuh rule-syntax gotchas.** Wazuh's default `OS_Regex` engine rejects
   `(a|b)` alternation — the FIM rules needed `<regex type="pcre2">`.
   Frequency-based correlation worked with `if_matched_sid` but **not**
   `if_matched_group`.

---

## Repository Contents

```
soc-home-lab/
├── README.md                  ← this file
├── RESUME.md                  ← ready-to-paste resume bullets
├── reports/                   ← six retrospective incident reports
├── detections/
│   ├── lab_rules.xml          ← the 9 custom detection rules
│   └── agent.conf             ← shared config: Windows Sysmon channel
└── evidence/
    ├── sample-alerts.md       ← alerts fired during attack validation
    └── screenshots/           ← four dashboard captures
```

---

## Skills Demonstrated

**Blue team / detection engineering** · Wazuh SIEM/XDR · Sysmon ·
MITRE ATT&CK mapping · detection-as-code · log correlation · File Integrity
Monitoring · Security Configuration Assessment (CIS)
**Systems & infra** · Linux (Ubuntu) administration · Windows 11 internals ·
pfSense / network segmentation · VMware virtualization · unattended OS
provisioning · SQLite / log troubleshooting · Bash

## Roadmap

- Retain the full Sysmon event alongside future PowerShell alerts.
- Convert rules to **Sigma** and auto-generate the Wazuh XML (portable
  detection-as-code).
- Add a threat-hunting write-up and an incident-response runbook.

---

> Lab environment on private RFC1918 addresses; no production systems or real
> credentials are involved. Built for hands-on learning in detection
> engineering and SOC operations.
