# Anomaly Detection and Log Management for Network Security

Ashriel Nhembo · ESIGELEC · Information System Security — Lab 5 · 29–30 November 2026

## Project Overview

One Ubuntu VM collected authentication, web and file-integrity events. Wazuh detected five controlled scenarios. A separate Elastic Stack installation indexed ten selected Wazuh records for historical analysis. One file-modification alert also reached the administrator’s Gmail inbox.

## Objectives

Trace each detection from its source to its Wazuh rule, verify the historical import independently, and give an analyst enough context to explain each dashboard count.

## Technology Stack

| Component | Installed configuration |
|---|---|
| Host | VMware Workstation, Ubuntu 22.04.5 LTS guest, 4 vCPUs and about 8 GiB RAM |
| Detection | Wazuh Manager 4.14.11, local log collection and file integrity monitoring (FIM) |
| Collection and web service | syslog-ng 3.35.1, Apache 2.4.52 |
| Native monitoring | Filebeat, Wazuh Indexer (OpenSearch 2.19.7, port 9200), Wazuh Dashboard (HTTPS 443) |
| Historical analysis | Elasticsearch 8.19.26 (HTTPS 9201 on loopback, transport 9301), Kibana 8.19.26 (HTTP 5601) |
| Automation | Bash, Python 3, Wazuh Integratord and Gmail SMTP over TLS |

## System Architecture

```mermaid
flowchart LR
  A["SSH and sudo: auth.log and journald"] --> M["Wazuh Manager"]
  B["Apache access.log"] --> S["syslog-ng"]
  T["Loopback TCP test: 5514"] --> S
  S --> L["Lab log files"]
  L --> M
  F["File integrity monitor"] --> M
  M --> J["Wazuh alert files"]
  J --> FB["Filebeat"]
  FB --> WI["Wazuh Indexer"]
  WI --> WD["Wazuh Dashboard"]
  J --> P["Python: select alerts and prepare NDJSON"]
  P --> E["Elasticsearch Bulk API on 9201"]
  E --> K["Kibana historical dashboard"]
  M --> I["Integratord and custom Python script"]
  I --> G["Gmail SMTP over TLS"]
  G --> N["Security notification inbox"]
```

## Installation and Setup

The [installation guide](docs/INSTALLATION.md) covers Wazuh, syslog-ng, Apache and FIM on the guest. The [Elastic dashboard guide](lab5/elastic-kibana/README.md) covers data-view selection, saved-object backups and verification. Configuration fragments live in [configs](configs/), the marker rule in [rules](rules/) and the mail integration in [integrations](integrations/).

## Log Collection and Processing

Wazuh monitors authentication events directly and detects file changes through syscheck. For web events, syslog-ng copies Apache’s original request line into `/var/log/lab5/apache_access.log` for the Wazuh Apache decoder. A separate loopback TCP listener writes to `/var/log/lab5/security.log`. Custom rule 100500 confirmed that a harmless marker reached Wazuh. [Collection screenshot](evidence/S00_02_Syslog_Collection.png) · [Indexed marker](evidence/S00_03_Integration_Rule_100500.png)

## Five Intrusion Scenarios

| Scenario | Objective and test method | Log source | Rule | Level | Observed result and evidence |
|---|---|---|---|---|---|
| SSH brute-force | Detect a burst of failed logins to an invalid lab account | SSH authentication logs | 5712 | 10 | Wazuh correlated repeated failures. [Alert](evidence/S01_02_SSH_Brute_Force_Rule_5712.png) |
| Unauthorized sudo | Check whether a restricted user’s attempt to run a privileged command is recorded | auth.log and journald | 5405 | 5 | sudo denied the command. [Denial](evidence/S02_04_Unauthorized_Sudo_Terminal_5405.png) |
| SQL injection pattern | Check recognition of SQL-like text in an HTTP parameter | Apache via syslog-ng | 31103 | 7 | Apache returned 404 and Wazuh flagged the request. [Detection](evidence/S03_09_SQL_Injection_Dashboard.png) |
| Path traversal pattern | Check recognition of a traversal-like file parameter | Apache via syslog-ng | 31104 | 6 | Apache returned 404 and Wazuh recorded the pattern. [Event details](evidence/S04_06_Path_Traversal_Details.png) |
| File integrity changes | Detect a modification, deletion and creation in the monitored directory | Wazuh syscheck | 550 / 553 / 554 | 7 / 7 / 5 | Each operation produced its corresponding rule. [FIM results](evidence/S05_12_Complete_FIM_Dashboard.png) |

To reproduce the **detection analysis** in Kibana Discover, select the lab data view and the two-day interval below. Run each KQL expression separately.

```text
rule.id.keyword: "5712"
rule.id.keyword: "5405"
rule.id.keyword: "31103"
rule.id.keyword: "31104"
rule.id.keyword: ("550" OR "553" OR "554")
```

## Wazuh Detection Results

The original Wazuh dashboard showed nine selected records on 29 November. The later Elastic import includes one more rule-554 file creation on 30 November, bringing the total to ten. The two sudo records describe the same denial observed through two collection sources. [Original metric](evidence/S07_04_Total_Alerts_PreFinal.png)

| Scenario | SSH failures | Unauthorized sudo | SQL pattern | Traversal | File modified | File deleted | File created |
|---|---:|---:|---:|---:|---:|---:|---:|
| Imported alert records | 1 | 2 | 1 | 1 | 2 | 1 | 2 |

## Elasticsearch and Kibana Integration

The assignment calls for Elasticsearch and Kibana. The lab registered Elastic’s signed 8.x APT repository and installed matching 8.19.26 packages. Package discovery initially failed without the repository. A stopped VMware NAT service later interrupted the Kibana download. Elasticsearch uses a 1 GiB JVM heap and listens on loopback HTTPS port 9201 to coexist with Wazuh Indexer. Kibana connects using the Elasticsearch trust configuration and serves the guest’s browser interface on port 5601. [Elasticsearch service](evidence/Elasticsearch_Service.png) · [Kibana package installation](evidence/Kibana_Installation.png)

Python selected the seven rule IDs from the active alert file and the compressed November 29 archive, normalized event time into `@timestamp`, and prepared bulk action/document pairs with stable identifiers. The report records HTTP 200, ten indexed documents and zero reported bulk errors. Kibana uses the data view **ESIGELEC Lab 5 - Wazuh Alerts** over `lab5-wazuh-alerts`. The verified Elastic path is a historical import. Continuous forwarding into this index remains unverified.

## Kibana Security Dashboard

**ESIGELEC Lab 5 — Security Monitoring and Anomaly Detection** stores an absolute time range covering both calendar days in Europe/Paris.

[Download the six-panel Kibana saved-object export](lab5/elastic-kibana/exports/final-dashboard.ndjson). It includes the data view and Discover evidence table.

![Six-panel Kibana dashboard from report figure 50](evidence/S08_42_Final_Security_Dashboard.png)

| Panel | Reading |
|---|---|
| Total Detected Security Alerts | Count of records: 10 |
| Alert Distribution by Severity Level | Level 5: four, level 6: one, level 7: four, level 10: one |
| Security Alerts by Attack Type | Seven values of `lab5_scenario.keyword`, totaling ten |
| Detection Frequency by Wazuh Rule | 550, 554 and 5405 each have two records. 553, 5712, 31103 and 31104 each have one. |
| Security Event Timeline | Three-hour buckets on `@timestamp`; nine events on November 29 and one on November 30 |
| Incident Evidence Table | Event time, rule ID, description, level, scenario, source IP or file path where present |

## Automated Email Notifications

Wazuh Integratord invokes the [Python integration](integrations/custom-gmail) for the seven listed rules. It sends the rule, severity and event context through Gmail SMTP with TLS on port 465. Credentials reside in a restricted guest-side file. The rule-550 delivery included the monitored file and changed checksums. This is the one rule with independently documented delivery. [Mail setup](docs/NOTIFICATIONS.md) · [Redacted delivery evidence](evidence/S06_05_Automated_Security_Notification_REDACTED.png)

## Verification and Testing

On the Ubuntu guest, check the services. In Kibana Console run the second block to reproduce the rule, severity and scenario reconciliation across the imported index.

```bash
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat syslog-ng apache2 elasticsearch kibana
```

```text
POST /_query?format=txt
{"query":"FROM lab5-wazuh-alerts | STATS alerts = COUNT(*) BY lab5_scenario.keyword, rule.id.keyword, rule.level | SORT alerts DESC"}
```

## Screenshots and Evidence

| Assignment requirement | Evidence |
|---|---|
| IDS deployment and service health | [Wazuh interface](evidence/S00_01_Wazuh_Dashboard.png) and [combined service check](evidence/S08_48_Stack_Health.png) |
| syslog-ng collection and anomaly detection | [Rule 100500](evidence/S00_03_Integration_Rule_100500.png) and the five scenario captures above |
| Log database and visualization | [Kibana Discover histogram](evidence/Kibana_Discover.png), [dashboard](evidence/S08_42_Final_Security_Dashboard.png) and the integration section |
| Notification bonus | [Delivered email](evidence/S06_05_Automated_Security_Notification_REDACTED.png) |
| Custom dashboard and architecture diagram | Six-panel Kibana view and Mermaid data paths above |
| Installation, testing and analysis | [Setup](docs/INSTALLATION.md), verification query above and [experimental analysis](docs/ANALYSIS.md) |

The [evidence register](docs/EVIDENCE_INDEX.md) preserves the original tests. The Elastic screenshots above come from figures 27, 29, 34, 47 and 50 of the final report. The Discover image is cropped to the search and histogram area.

## Troubleshooting

An empty Discover view initially reflected a narrow relative time filter. Set the absolute November 29–30 interval before investigating ingestion. For missing historical alerts, check rotated archives as well as the current JSON file. For unavailable packages, check the signed APT source, VMware NAT, gateway and DNS. The [installation notes](docs/INSTALLATION.md) also record the package-manager lock and Wazuh Manager timeout.

## Security Considerations

Elasticsearch requires authentication and TLS. Kibana’s HTTP interface was used on the private lab network. The repository excludes local passwords, mail settings, enrollment material and raw alert archives. The web tests produced pattern detections and HTTP 404 responses. The evidence demonstrates detection and a denied sudo operation; active IPS blocking was outside the evaluation.

## Limitations

The single-VM dataset contains ten selected records. It cannot establish detection accuracy under production traffic. Duplicate authentication sources affect incident counts. Mail delivery depends on network availability. The report verifies one historical import and one rule-specific email delivery.

## Future Improvements

Test incremental forwarding with a fresh benign event and verify the same stable ID end to end. Correlate duplicate authentication records before counting distinct incidents. Add retry handling and rate limits to the email integration.

## Conclusion

The lab traces five controlled scenarios from log collection through Wazuh detection. The Kibana dashboard accounts for all ten historical records, while the rule-550 email provides a separate end-to-end notification check.

## References

- [Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html)
- [Wazuh custom integrations](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html)
- [Elastic 8.19 Debian installation guide](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/deb.html)
- [Kibana 8.19 saved objects](https://www.elastic.co/guide/en/kibana/8.19/managing-saved-objects.html)
- Ashriel Nhembo, ESIGELEC Information System Security Lab 5, final report, pp. 4–28 and evidence appendices.
