# Resume Bullets — SOC Home Lab

Pick 2–4. They're written in the standard **action + what + impact/skill**
form recruiters and ATS parsers reward. Keep every claim truthful — all of
these map to work in this repo.

## Project header (for a Projects section)

> **SOC Home Lab — Wazuh SIEM & Detection Engineering** · _Wazuh, Sysmon,
> MITRE ATT&CK, Ubuntu, Windows 11, pfSense, VMware_
> [github.com/<you>/soc-home-lab](#)

## Bullets (strongest first)

- Built a Wazuh SIEM/XDR home lab monitoring **4 Linux and Windows endpoints**
  across a segmented pfSense/VMware network, ingesting SSH (journald), Windows
  **Sysmon**, File Integrity Monitoring, and CIS configuration-assessment
  telemetry.

- Authored **9 custom detection rules as version-controlled code**, each mapped
  to **MITRE ATT&CK** (T1110, T1078, T1136, T1098, T1059.001, T1003.001,
  T1087), covering SSH brute force, post-compromise login, account creation,
  auth-file tampering, encoded PowerShell, LSASS credential access, and account
  discovery.

- Engineered a **multi-stage correlation rule** that escalates to a critical
  alert only when a *successful* SSH login arrives from a source IP that just
  produced 6+ failed logins — cutting single-event noise while catching the
  "brute force that worked."

- **Validated detections end-to-end** by simulating attacks (SSH brute force,
  Linux user creation, `/etc/passwd` modification, `net.exe` recon) and
  confirming correlated alerts fired in the SIEM.

- Diagnosed a silently-broken Windows Sysmon pipeline by querying the agent's
  **syscollector SQLite store from the manager**, traced it to a missing shared
  `agent.conf` EventChannel subscription, and restored **400+ Sysmon
  process-creation events** feeding the detection rules.

- Automated **unattended Windows 11 provisioning** (autounattend + scripted
  Sysmon/Wazuh agent install) for repeatable endpoint rebuilds; resolved a
  WinPE disk-detection failure by switching the virtual disk controller to SATA
  AHCI.

## LinkedIn / cover-letter one-liner

> I built a Wazuh-based SOC lab and wrote MITRE ATT&CK-mapped detection rules
> as code, then proved each one by simulating the attack it's meant to catch —
> from SSH brute-force correlation to Sysmon-based Windows recon detection.
