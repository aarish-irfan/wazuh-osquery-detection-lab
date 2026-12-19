# 🛡️🔍 osqueryd Detection Pipeline with Wazuh SIEM

![Platform](https://img.shields.io/badge/Endpoint-Windows%20Server%202022-0078D6?logo=windows&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh%204.14.8-00A9E0)
![Telemetry](https://img.shields.io/badge/Telemetry-osqueryd-1E293B)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-C62828)

Scheduled `osqueryd` endpoint detection pipeline on Windows Server 2022 forwarding differential JSON logs to a Wazuh SIEM manager, enriched with custom detection rules (`100100–100105`), Sigma rules, and MITRE ATT&CK mappings.

---

## 📌 Overview

This project transitions from ad-hoc `osqueryi` queries to **standing endpoint detection** by running `osqueryd` as a Windows service with a scheduled query pack. Differential results are ingested by the Wazuh agent and evaluated against custom manager rules to alert on:

* Processes executing from `Temp`, `AppData`, or `C:\Users\Public\`
* Unexpected network listeners binding to `0.0.0.0` or `::` on non-baseline ports
* New Run keys or Startup folder persistence entries
* Newly enabled scheduled tasks
* `svchost.exe` executing outside `C:\Windows\System32\`

---

## 🏗️ Architecture

```text
+-----------------------+      +-------------------------+      +---------------------+      +-----------------------+      +------------------------+
|  osqueryd on          |      |  osqueryd.results.log   |      |  Wazuh Agent        |      |  Wazuh Manager        |      |  Wazuh Dashboard       |
|  Windows Server 2022  | ---> |  (JSON Lines,           | ---> |  <localfile> (json) | ---> |  Custom Rules         | ---> |  Alerts + MITRE        |
|  detection_pack.conf  |      |   differential mode)    |      |  AD-DC (v4.14.8)    |      |  100100 - 100105      |      |  ATT&CK Tags           |
+-----------------------+      +-------------------------+      +---------------------+      +-----------------------+      +------------------------+
```

**Why Differential Mode?**  
Instead of re-logging the entire system snapshot on every interval, differential mode emits only rows **added** or **removed** since the previous run. Each new event produces a single JSON record, reducing log volume and alert noise.

---

## 💻 Lab Environment

| Component | Details |
| :--- | :--- |
| **Endpoint** | Windows Server 2022 VM, `osquery` + Wazuh agent `4.14.8` (Agent name: `AD-DC`) |
| **SIEM** | Wazuh `4.14.8` OVA (manager, indexer, dashboard) |
| **Network** | VirtualBox Host-only `192.168.56.0/24` (Endpoint: `192.168.56.101`, Wazuh: `192.168.56.103`); endpoint has no internet access |
| **Constraint** | Limited host RAM — only the Wazuh VM and the endpoint VM were run, one at a time where possible |

---

## 📊 Status Summary

| Stage | Status | Evidence |
| :--- | :--- | :--- |
| Wazuh manager, indexer, and dashboard running | Done | Figures 1, 7 |
| Windows endpoint enrolled as Wazuh agent (`Active`) | Done | Figures 3, 4 |
| `osqueryd` installed, config & pack deployed, JSON validated | Done | Figure 5 |
| `osqueryd.results.log` generating `scheduled_tasks` events | Done | Figure 6 |
| Agent `<localfile>` forwarding + custom rules `100100–100105` | Prepared (configs written; end-to-end alert test pending) | `configs/wazuh/` |
| Simulation of the four detection conditions | Planned (validation script ready) | `scripts/simulate_and_cleanup.ps1` |

---

## 📁 Repository Structure

```text
wazuh-osquery-detection-lab/
├── README.md
├── configs/
│   ├── osquery/
│   │   ├── osquery.conf
│   │   └── packs/
│   │       └── detection_pack.conf
│   └── wazuh/
│       ├── ossec_localfile_snippet.xml
│       └── local_rules.xml
├── scripts/
│   └── simulate_and_cleanup.ps1
├── sigma/
│   ├── proc_temp_appdata_osquery.yml
│   ├── persistence_startup_task_osquery.yml
│   ├── listener_all_interfaces_osquery.yml
│   └── svchost_wrong_path_osquery.yml
└── docs/
    ├── LAB_REPORT.md
    ├── REPO_SETUP.md
    ├── osqueryd-detection-pipeline-report.pdf
    └── screenshots/
        ├── 01-wazuh-dashboard-overview.png
        ├── 02-virtualbox-snapshot.png
        ├── 03-agent-log-connected.png
        ├── 04-endpoints-summary-active.png
        ├── 05-osquery-config-validated.png
        ├── 06-osqueryd-results-log.png
        └── 07-wazuh-manager-api-status.png
```

---

## 🎯 Detection Pack & MITRE ATT&CK Mapping

### Scheduled Queries (`configs/osquery/packs/detection_pack.conf`)

| Query Name | Interval | What It Detects | ATT&CK ID |
| :--- | :--- | :--- | :--- |
| `temp_appdata_processes` | `60s` | Processes with image path under `Temp`, `AppData`, or `C:\Users\Public\` | `T1059` (`T1204`) |
| `listening_all_interfaces` | `60s` | Listeners on `0.0.0.0` / `::` with port `< 49152` outside baseline (`135, 139, 445, 5040`) | `T1571` |
| `startup_items` | `300s` | New Run keys or Startup folder entries | `T1547.001` |
| `scheduled_tasks` | `300s` | New enabled scheduled tasks (`next_run_time` excluded to avoid differential flapping) | `T1053.005` |
| `svchost_wrong_path` | `60s` | `svchost.exe` running outside `C:\Windows\System32\` | `T1036.005` |

### Wazuh Custom Rules (`configs/wazuh/local_rules.xml`) & Sigma Equivalents

Wazuh's built-in JSON decoder extracts `name`, `action`, and `columns.*` directly from `osqueryd.results.log`, so no custom decoder is required.

| Rule ID | Level | Trigger Condition (`action=added`) | MITRE Technique & Tactic | Sigma Rule File |
| :--- | :---: | :--- | :--- | :--- |
| `100100` | `3` | Parent grouping rule (`name` matches `^pack_detection_pack_`) | — | — |
| `100101` | `10` | `temp_appdata_processes` | `T1059` (Execution) | `sigma/proc_temp_appdata_osquery.yml` |
| `100102` | `10` | `listening_all_interfaces` | `T1571` (Command and Control) | `sigma/listener_all_interfaces_osquery.yml` |
| `100103` | `9` | `startup_items` | `T1547.001` (Persistence) | `sigma/persistence_startup_task_osquery.yml` |
| `100104` | `9` | `scheduled_tasks` | `T1053.005` (Persistence) | `sigma/persistence_startup_task_osquery.yml` |
| `100105` | `12` | `svchost_wrong_path` | `T1036.005` (Defense Evasion) | `sigma/svchost_wrong_path_osquery.yml` |

---

## ⚙️ Deployment Guide

### 1. Configure `osqueryd` (Windows Endpoint)

Copy the configuration files to:
* `C:\Program Files\osquery\osquery.conf`
* `C:\Program Files\osquery\packs\detection_pack.conf`

`osquery.conf` uses the `filesystem` config and logger plugins, UTC timestamps, `hostname` as the host identifier, `schedule_splay_percent: "10"`, and writes differential JSON lines to `C:\Program Files\osquery\log\osqueryd.results.log`.

Validate JSON syntax and restart the service in **PowerShell (Administrator)**:

```powershell
Get-Content "C:\Program Files\osquery\osquery.conf" -Raw | ConvertFrom-Json | Out-Null; "conf OK"
Get-Content "C:\Program Files\osquery\packs\detection_pack.conf" -Raw | ConvertFrom-Json | Out-Null; "pack OK"
Restart-Service osqueryd
Start-Sleep 90
Get-Content "C:\Program Files\osquery\log\osqueryd.results.log" -Tail 5
```

### 2. Enable Log Forwarding on the Wazuh Agent

Add the snippet from `configs/wazuh/ossec_localfile_snippet.xml` inside `<ossec_config>` in `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<localfile>
  <location>C:\Program Files\osquery\log\osqueryd.results.log</location>
  <log_format>json</log_format>
</localfile>
```

Restart the agent and verify connectivity:

```powershell
Restart-Service WazuhSvc
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```

### 3. Deploy & Test Custom Rules on the Wazuh Manager

Append `configs/wazuh/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`, test with `wazuh-logtest` using a line from `osqueryd.results.log`, then restart the manager:

```bash
sudo /var/ossec/bin/wazuh-logtest
sudo systemctl restart wazuh-manager
```

---

## 🧪 Validation Plan & Simulation

> **Safety Note:** Run simulations **only inside an isolated lab VM** with a clean snapshot taken beforehand.

| # | Benign Trigger | Expected `osquery` Result | Expected Rule | ATT&CK | Observed |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | Copy `notepad.exe` to `%TEMP%\updater.exe` and launch | `temp_appdata_processes` (`added`) | `100101` | `T1059` | *Pending* |
| 2 | Copy `notepad.exe` to `%TEMP%\svchost.exe` and launch | `svchost_wrong_path` (+ `temp_appdata_processes`), `added` | `100105` | `T1036.005` | *Pending* |
| 3 | Add `HKCU\...\Run\LabTest` + `LabTestTask` (`onlogon`) | `startup_items`, `scheduled_tasks` (`added`) | `100103`, `100104` | `T1547.001`, `T1053.005` | *Pending* |
| 4 | Start `TcpListener` on `0.0.0.0:4444` | `listening_all_interfaces` (`added`) | `100102` | `T1571` | *Pending* |

*(The included PowerShell script uses `notepad.exe` for `updater.exe` so the process stays running across the 60-second polling interval, and limits cleanup strictly to processes running from `*\Temp\*`.)*

Run from **PowerShell (Administrator)** inside the lab VM:

```powershell
# 1. Trigger all 4 conditions (keep this window open for 5–6 minutes for 300s queries)
.\scripts\simulate_and_cleanup.ps1 -Mode Simulate

# 2. In a second PowerShell window, check osqueryd.results.log
.\scripts\simulate_and_cleanup.ps1 -Mode Check

# 3. After capturing alerts in Wazuh Dashboard (rule.groups: osquery_pack), clean up
.\scripts\simulate_and_cleanup.ps1 -Mode Cleanup
```

---

## 📸 Screenshots & Evidence

* **Figure 1 — Wazuh Dashboard Overview (`https://192.168.56.103`)**  
  ![Wazuh Dashboard Overview](docs/screenshots/01-wazuh-dashboard-overview.png)

* **Figure 2 — VirtualBox Clean Snapshot (`clean-before-osquery`)**  
  ![VirtualBox Snapshot](docs/screenshots/02-virtualbox-snapshot.png)

* **Figure 3 — Agent Log Connected (`[192.168.56.103]:1514/tcp`)**  
  ![Agent Log Connected](docs/screenshots/03-agent-log-connected.png)

* **Figure 4 — Endpoints Summary (`AD-DC` Active, Windows Server 2022, v4.14.8)**  
  ![Endpoints Summary Active](docs/screenshots/04-endpoints-summary-active.png)

* **Figure 5 — `osquery.conf` & `detection_pack.conf` Deployed and JSON Validated**  
  ![osquery Config Validated](docs/screenshots/05-osquery-config-validated.png)

* **Figure 6 — `osqueryd.results.log` Emitting `pack_detection_pack_scheduled_tasks` Events**  
  ![osqueryd Results Log](docs/screenshots/06-osqueryd-results-log.png)

* **Figure 7 — Wazuh Manager Active & `wazuh-apid` Listening on Port `55000`**  
  ![Wazuh Manager API Status](docs/screenshots/07-wazuh-manager-api-status.png)

---

## 🛠️ Troubleshooting Log

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| Dashboard unreachable from host | Wazuh VM on NAT Network | Added Host-only adapter using `192.168.56.103` |
| Dashboard: *"server is not ready yet"* | Indexer still starting on a slow VM (`systemd` timeout) | Increased `TimeoutStartSec` via systemd drop-in, waited for indexer, restarted dashboard |
| Agent showed `Disconnected` | `ossec.conf` pointed to old NAT IP (`10.0.2.4`) | Updated manager `<address>` to `192.168.56.103` and restarted `WazuhSvc` |
| RocksDB lock error during config check | Running `osqueryd` service holds `osquery.db` | Inspected service & results log instead; use `--database_path` for ad-hoc checks |
| Results log empty after install | Service started before custom config existed | Validated both JSON files and restarted `osqueryd` |
| Dashboard: *"No API available to connect"* | Lost API connection after host sleep / VM clock jump | Verified `wazuh-apid` on `:55000`, restarted dashboard, performed hard refresh |
| No internet on endpoint VM | Isolated Host-only network by design | Transferred `osquery` MSI and configs via VirtualBox shared folder |

---

## ⚠️ Limitations & Next Steps

* **Polling Interval Gap:** A short-lived process that starts and exits between two `60s` polls may be missed; enabling `process_events` (audit/ETW) or shortening the interval helps reduce this gap.
* **Initial Baseline Burst:** The first `osqueryd` run emits `"action": "added"` for existing startup items and scheduled tasks, which should be filtered out or baselined before alerting.
* **Allowlist Tuning:** Legitimate updaters in `AppData` and internal service ports should be baselined and excluded to reduce false positives.
* **Next Steps:** Load `local_rules.xml` on the manager, verify with `wazuh-logtest`, run the four simulations on a host with sufficient RAM, capture alert/MITRE screenshots, and update the **Observed** column above.

---

## 📚 Documentation

* [Lab Report (Markdown)](docs/LAB_REPORT.md)
* [Repository Setup Guide](docs/REPO_SETUP.md)
* [Full Lab Report (PDF)](docs/osqueryd-detection-pipeline-report.pdf)

---

## 👤 Author

**Muhammad Aarish**
