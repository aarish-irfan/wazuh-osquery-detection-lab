# osqueryd Detection Pipeline with Wazuh SIEM

**Scheduled osquery Detection Forwarded to a Wazuh SIEM**  
**Author:** Muhammad Aarish  
**Environment:** Windows Server 2022 + Wazuh 4.14.8  

---

## 1. Objective

Move from one-off `osqueryi` queries to standing detection: run `osqueryd` with a scheduled query pack on a Windows host, forward the results to Wazuh, and turn them into MITRE ATT&CK-mapped alerts. The pack covers:
- Processes running from `Temp`, `AppData`, or `Users\Public` (`T1059`)
- Unexpected listeners on `0.0.0.0` / `::` (`T1571`)
- New startup items (`T1547.001`) and scheduled tasks (`T1053.005`)
- `svchost.exe` running outside `C:\Windows\System32` (`T1036.005`)

---

## 2. Architecture

```text
osqueryd on Windows Server 2022
   └──> osqueryd.results.log (JSON lines, differential mode)
           └──> Wazuh agent localfile (json)
                   └──> Wazuh manager rules (100100–100105)
                           └──> Dashboard alerts + MITRE ATT&CK tags
```

**Differential Mode:** Only rows added or removed since the previous run are logged, so each new event produces one record instead of repeating every interval.

---

## 3. Lab Environment

| Component | Details |
| :--- | :--- |
| **Endpoint** | Windows Server 2022 VM, `osquery` + Wazuh Agent `4.14.8`, agent name `AD-DC` |
| **SIEM** | Wazuh `4.14.8` OVA (manager, indexer, dashboard) |
| **Network** | VirtualBox Host-only `192.168.56.0/24` (endpoint `.101`, Wazuh `.103`); endpoint has no internet access |
| **Constraint** | Limited host RAM: Wazuh VM and endpoint VM run one at a time where possible |

---

## 4. Status Summary

| Task | Status | Evidence |
| :--- | :--- | :--- |
| Wazuh manager, indexer and dashboard running | Done | Figures 1, 7 |
| Windows endpoint enrolled as Wazuh agent (`Active`) | Done | Figures 3, 4 |
| `osqueryd` installed, config + pack deployed, JSON valid | Done | Figure 5 |
| `osqueryd.results.log` producing `scheduled_tasks` events | Done | Figure 6 |
| Agent `localfile` forwarding + custom rules `100100–100105` | Prepared | Configs & rules ready in `configs/wazuh/` |
| Simulation of the four detection conditions | Planned | Validation plan in Section 8 |

---

## 5. Implementation Summary

### 5.1 Wazuh Server & Dashboard
- Wazuh OVA configured on Host-only network (`192.168.56.103`).
- Dashboard reachable at `https://192.168.56.103` after indexer startup and health checks.
- Clean VirtualBox snapshot (`clean-before-osquery`) taken on the Windows Server VM prior to changes.

### 5.2 Wazuh Agent Enrollment
- Updated `ossec.conf` manager `<address>` from old NAT IP (`10.0.2.4`) to `192.168.56.103`.
- Restarted `WazuhSvc`; agent `AD-DC` connected on `1514/tcp` and reported **Active**.

### 5.3 `osqueryd` Configuration & Detection Pack
- **`osquery.conf`**: Filesystem logger, UTC timestamps, `host_identifier: hostname`, pack loaded from `C:\Program Files\osquery\packs\detection_pack.conf`.
- **`detection_pack.conf`**: Five scheduled queries:

| Query | Interval | Detects | MITRE ATT&CK |
| :--- | :---: | :--- | :--- |
| `temp_appdata_processes` | 60 s | Process image path under `Temp`, `AppData`, or `Users\Public` | `T1059` |
| `listening_all_interfaces` | 60 s | New listener on `0.0.0.0` / `::` outside baseline port allowlist | `T1571` |
| `startup_items` | 300 s | New Run key / Startup folder entry | `T1547.001` |
| `scheduled_tasks` | 300 s | New enabled scheduled task (`next_run_time` excluded to avoid flapping) | `T1053.005` |
| `svchost_wrong_path` | 60 s | `svchost.exe` outside `C:\Windows\System32` | `T1036.005` |

---

## 6. Forwarding & Wazuh Rules

- **Agent side:** Monitor `C:\Program Files\osquery\log\osqueryd.results.log` with `<log_format>json</log_format>` in `ossec.conf`.
- **Manager side:** Custom rules `100100–100105` in `/var/ossec/etc/rules/local_rules.xml` leveraging Wazuh's built-in JSON decoder.

| Detection | Source Query | Wazuh Rule | ATT&CK Technique | Level |
| :--- | :--- | :---: | :--- | :---: |
| Process executing from Temp/AppData | `temp_appdata_processes` | `100101` | `T1059` (Execution) | 10 |
| Listener on `0.0.0.0`, non-standard port | `listening_all_interfaces` | `100102` | `T1571` (Command & Control) | 10 |
| New startup item | `startup_items` | `100103` | `T1547.001` (Persistence) | 9 |
| New scheduled task | `scheduled_tasks` | `100104` | `T1053.005` (Persistence) | 9 |
| `svchost.exe` outside System32 | `svchost_wrong_path` | `100105` | `T1036.005` (Defense Evasion) | 12 |

---

## 7. Sigma Detection Logic

Four Sigma-style YAML rules mapped to MITRE ATT&CK are included in the `sigma/` directory:
- `proc_temp_appdata_osquery.yml` (`T1059`)
- `persistence_startup_task_osquery.yml` (`T1547.001`, `T1053.005`)
- `listener_all_interfaces_osquery.yml` (`T1571`)
- `svchost_wrong_path_osquery.yml` (`T1036.005`)

---

## 8. Validation Plan (Benign Triggers)

| # | Condition (Benign Trigger) | Expected osquery Result | Expected Rule | ATT&CK | Observed |
| :---: | :--- | :--- | :---: | :--- | :---: |
| 1 | Copy `notepad.exe` to `%TEMP%\updater.exe` and run | `temp_appdata_processes`, `added` | `100101` | `T1059` | _Pending_ |
| 2 | Copy `notepad.exe` to `%TEMP%\svchost.exe` and run | `svchost_wrong_path` (+ `temp_appdata_processes`), `added` | `100105` | `T1036.005` | _Pending_ |
| 3 | `HKCU` Run key + `schtasks` onlogon task | `startup_items` and `scheduled_tasks`, `added` | `100103`, `100104` | `T1547.001`, `T1053.005` | _Pending_ |
| 4 | `TcpListener` on `0.0.0.0:4444` | `listening_all_interfaces`, `added` | `100102` | `T1571` | _Pending_ |

*(Use `scripts/simulate_and_cleanup.ps1` in an isolated lab VM only.)*

---

## 9. Troubleshooting Log

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| Dashboard unreachable from host | Wazuh VM on NAT Network | Added Host-only adapter (`192.168.56.103`) |
| Dashboard: *"server is not ready yet"* | Indexer still starting on slow VM; systemd timeout | Raised `TimeoutStartSec` via drop-in, waited, restarted dashboard |
| Agent showed `Disconnected` | `ossec.conf` pointed to old NAT IP `10.0.2.4` | Set manager address to `192.168.56.103`, restarted `WazuhSvc` |
| RocksDB lock error during config check | `osqueryd` service already running and holding `osquery.db` | Checked service/log instead of second instance; use `--database_path` for ad-hoc checks |
| Results log empty after install | Service started before custom config existed | Validated JSON, restarted `osqueryd` (first run logs baseline) |
| Dashboard: *"No API available to connect"* | Lost API after host sleep / VM clock jump | Confirmed `wazuh-apid` on `:55000`, restarted dashboard, hard refresh |
| No internet on endpoint VM | Isolated Host-only network by design | Moved osquery MSI and configs via VirtualBox shared folder |

---

## 10. Limitations & Next Steps

- **Polling Interval:** Processes that start and exit between two 60 s runs can be missed; `process_events` (audit/ETW) or a shorter interval closes this gap.
- **First-Run Baseline:** Initial run logs existing startup items and tasks as `"added"`; exclude baseline bursts from alerting.
- **Allowlist Tuning:** Tune port and path allowlists (e.g., Teams/Chrome updaters) to reduce false positives.
- **Next Steps:** Load `local_rules.xml` on the manager, verify with `wazuh-logtest`, run the four triggers from Section 8, and record live alert screenshots.