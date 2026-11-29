# ESIGELEC Lab 5 — Network Security Anomaly Detection & Log Management

**Course:** Information System Security · **Lab:** 5 · **Student:** Ashriel Nhembo  
**Lab session:** 29 November 2026 · **Platform:** VMware Workstation / Ubuntu 22.04.5 LTS  
**Primary tools:** Wazuh 4.14.11, syslog-ng 3.35.1, Apache HTTP Server 2.4.52, Python 3, Gmail SMTP.

> **Scope:** This is a supervised defensive cybersecurity laboratory. All test requests and authentication attempts targeted the student's own local Ubuntu VM (`127.0.0.1`). No external systems were tested. The screenshots document the observed execution; instructions are written to enable reproducibility, not to claim an independent verification by anyone else.

## Project objective

Collect relevant operating-system and web security logs, detect suspicious activity, store searchable alerts, visualize attack patterns, and send an actionable email notification. The assignment requires at least five intrusion scenarios, a clear installation and user guide, and evidence-backed analysis.

## Architecture

```mermaid
flowchart TD
  A["SSH and sudo activity"] --> B["Authentication log /var/log/auth.log"]
  C["Local HTTP test requests"] --> D["Apache access.log"]
  D --> E["syslog-ng file collector"]
  E --> F["/var/log/lab5/apache_access.log"]
  G["Controlled local test events"] --> H["syslog-ng TCP 127.0.0.1:5514"]
  H --> I["/var/log/lab5/security.log"]
  B --> J["Wazuh Manager: logcollector + analysis"]
  F --> J
  I --> J
  K["Wazuh FIM: /opt/lab5/fim"] --> J
  J --> L["alerts.json + Filebeat"]
  L --> M["Wazuh Indexer"]
  M --> N["Wazuh Dashboard / Threat Hunting"]
  J --> O["Wazuh Integratord: custom-gmail"]
  O --> P["Gmail SMTP over TLS"]
  P --> Q["Administrator inbox"]
```

**Important architecture deviation:** The lab handout explicitly names **Elasticsearch and Kibana**. This implementation actually uses **Wazuh Indexer and Wazuh Dashboard**, not an Elasticsearch/Kibana deployment. The substituted capabilities are analogous but **do not satisfy an exact-product requirement** unless the instructor accepts the substitution. See [Architecture & compliance](docs/ARCHITECTURE.md).

## Detections recorded in the lab

| # | Controlled scenario | Source log / monitor | Observed Wazuh rule | Observation |
|---|---|---|---|---|
| 1 | Repeated invalid-user SSH login attempts | `/var/log/auth.log` | `5712` (level 10) | Brute-force correlation alert shown |
| 2 | Restricted account `lab5test` attempts `sudo /usr/bin/id` | `/var/log/auth.log` | `5405` (level 5) | `user NOT in sudoers`; denied |
| 3 | SQL-like URL parameter to localhost Apache | Apache via syslog-ng | `31103` (level 7) | SQL-injection pattern detected; HTTP 404 |
| 4 | URL containing `../../etc/passwd` | Apache via syslog-ng | `31104` (level 6) | Suspicious path traversal detected; HTTP 404 |
| 5 | Controlled protected-file modification, addition, deletion | Wazuh FIM | `550`, `554`, `553` | All three observed in dashboard |

The [custom rule 100500 event](evidence/S00_03_Integration_Rule_100500.png) shows a syslog-ng test message in Wazuh Threat Hunting. The [redacted Gmail notification](evidence/S06_05_Automated_Security_Notification_REDACTED.png) shows a delivered rule `550` alert with its timestamp, file path, severity and checksums.

> The final dashboard snapshot showed **9 matching alert records** during its selected time window. This number is not the number of unique attacks and changes as the time filter changes. There were duplicate sudo event records from `journald` and `/var/log/auth.log`.

## Getting started

The [documentation directory](docs/) contains the installation, detection, dashboard and notification guides.

1. Read [Installation](docs/INSTALLATION.md) and [Architecture](docs/ARCHITECTURE.md).
2. Apply the sanitized templates from [`configs/`](configs/) and [`rules/`](rules/) to a **lab VM**. Do not copy entire system configuration files blindly.
3. Follow the [Scenario test procedures](docs/SCENARIOS.md) to reproduce all five cases.
4. View alerts and rebuild the charts using [Dashboard guide](docs/DASHBOARD.md).
5. Set up optional automated Gmail delivery following [Notifications](docs/NOTIFICATIONS.md).
6. Browse the [lab screenshots](evidence/) or find a detection in the [evidence index](docs/EVIDENCE_INDEX.md).
7. Discuss limitations in [Analysis](docs/ANALYSIS.md) and [Report outline](docs/REPORT_OUTLINE.md).

## Repository structure

```text
.
├── README.md
├── .gitignore
├── configs/
│   ├── syslog-ng/lab5.conf
│   ├── syslog-ng/lab5-apache.conf
│   └── wazuh/OSSEC_SNIPPETS.md
├── rules/lab5_rules.xml
├── integrations/custom-gmail
├── integrations/gmail.example.json
├── scripts/verify_services.sh
├── docs/
│   ├── INSTALLATION.md
│   ├── ARCHITECTURE.md
│   ├── SCENARIOS.md
│   ├── DASHBOARD.md
│   ├── NOTIFICATIONS.md
│   ├── EVIDENCE_INDEX.md
│   ├── ANALYSIS.md
│   ├── REPORT_OUTLINE.md
│   └── PUBLISH_TO_GITHUB.md
└── evidence/                    # Lab screenshots and redacted Gmail notification
```

## Information security

This repository includes **no live SMTP credentials, Wazuh API passwords, private keys or certificate archives**. Do not commit `/var/ossec/etc/lab5/gmail.json`, `wazuh-install-files.tar`, logs with private data, or full `/var/ossec/etc/ossec.conf`. See [GitHub publishing guide](docs/PUBLISH_TO_GITHUB.md).

## Authoritative references

- [Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html)
- [Wazuh custom integrations](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html)
- [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh Indexer](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/index.html)
- [GitHub: Add a locally hosted project](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github)
