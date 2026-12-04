# Dashboard Screenshots

Captured live from the Wazuh dashboard (`https://192.168.236.128`).

| File | What it shows |
|------|---------------|
| `01-dashboard-overview.png` | Wazuh Overview — 3 active agents (0 disconnected) and the 24h alert severity breakdown (High 11, Medium 574, Low 1,257). |
| `02-threat-hunting-mitre.png` | Threat Hunting dashboard — 1,842 events, alert-level evolution over time, **Top 10 MITRE ATT&CK** techniques (Valid Accounts, SSH, Password Guessing, …), and alerts per agent. |
| `03-custom-detections-firing.png` | Events filtered by `rule.groups:soc` — the custom detection hits: SSH brute force (100100/100101), post-compromise login (100102), new user (100110), FIM (100120), **Encoded PowerShell (100200)**, and Windows net.exe recon (100202), across `agent1` and `endpoint1`. |
| `04-bruteforce-correlation-detail.png` | Full document detail for alert **100102** — `data.srcip`, the raw sshd log, `rule.level 13`, and `rule.mitre.id: T1078, T1110` with the mapped tactics/techniques. |
| `05-encoded-powershell-detection.png` | Same `rule.groups:soc` view after triggering the Windows attacks — **`100200` "Lab: Encoded PowerShell execution on endpoint1"** (level 12) now appears alongside the net.exe recon hits. |
