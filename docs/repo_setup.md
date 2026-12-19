# GitHub Repository Metadata

**Repository Name:**
`wazuh-osquery-detection-lab`

**Description (About Section):**
`Scheduled osqueryd detection pipeline on Windows Server 2022 forwarding differential JSON logs to Wazuh 4.14.8 SIEM, with custom rules (100100-100105), Sigma logic, and MITRE ATT&CK mappings.`

**Topics (Tags):**
`wazuh` `osquery` `siem` `endpoint-monitoring` `detection-engineering` `mitre-attack` `sigma-rules` `windows-server` `blue-team` `soc-lab`

**Recommended Folder Structure:**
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
├── sigma/
│   ├── proc_temp_appdata_osquery.yml
│   ├── persistence_startup_task_osquery.yml
│   ├── listener_all_interfaces_osquery.yml
│   └── svchost_wrong_path_osquery.yml
├── scripts/
│   └── simulate_and_cleanup.ps1
└── docs/
    ├── LAB_REPORT.md
    ├── REPO_SETUP.md
    ├── osqueryd-detection-pipeline-report.pdf
    └── screenshots/
        ├── 01-wazuh-dashboard-overview.png
        ├── 02-vm-snapshot.png
        ├── 03-agent-log-connected.png
        ├── 04-endpoints-summary-active.png
        ├── 05-osquery-config-validated.png
        ├── 06-osqueryd-results-log.png
        ├── 07-wazuh-manager-api-status.png
        ├── 08-agent-localfile-forwarding.png
        ├── 09-wazuh-logtest-rules.png
        ├── 10-simulation-triggers-and-log.png
        ├── 11-wazuh-alerts-events.png
        └── 12-mitre-attack-dashboard.png
```