# Architecture, log flow, and technology compliance

## Logical data paths

- **Authentication:** OpenSSH and `sudo` generate authentication records; syslog-ng writes `/var/log/auth.log`; Wazuh Manager reads that file using a `syslog` localfile source. A default `journald` source also generated some duplicate sudo alerts.
- **Web:** Apache logs inbound HTTP requests in `/var/log/apache2/access.log`. syslog-ng copies the original message to `/var/log/lab5/apache_access.log`, where Wazuh reads it as `apache` format. This preserves the HTTP request line for built-in web rules `31103` and `31104`.
- **Local test syslog:** `logger -T` transmits a single harmless marker through a localhost-only syslog-ng TCP listener on 5514; a custom Wazuh rule `100500` verifies ingestion.
- **File integrity:** The Wazuh FIM module monitors `/opt/lab5/fim` in real-time and compares file metadata, timestamps, size and hashes against its baseline.
- **Alert transport:** Wazuh Manager emits JSON alerts, Filebeat ships alerts to Wazuh Indexer, Dashboard queries the indexed records.
- **Outbound notifications:** Wazuh Integratord passes selected JSON alerts to `custom-gmail`, which connects to Gmail over TLS (SMTP port 465). Gmail App Password is local and excluded from this repository.

## Architecture diagram

```mermaid
flowchart LR
 subgraph LabVM["Ubuntu 22.04.5 LTS - VMware"]
 SSH["OpenSSH + sudo"] --> AUTH["auth.log"]
 WEB["Apache"] --> ACCESS["access.log"]
 ACCESS --> SYS["syslog-ng"]
 SYS --> WEBLOG["lab5/apache_access.log"]
 LOCAL["logger TCP 5514"] --> SYS
 SYS --> TEST["lab5/security.log"]
 AUTH --> M["Wazuh Manager"]
 WEBLOG --> M
 TEST --> M
 FIM["Wazuh FIM"] --> M
 M --> F["Filebeat"]
 F --> IDX["Wazuh Indexer"]
 IDX --> DASH["Wazuh Dashboard"]
 M --> INT["Integratord: custom-gmail"]
 end
 INT --> SMTP["Gmail SMTP TLS"]
 SMTP --> INBOX["Security email inbox"]
```

## Lab rubric gap: Elasticsearch and Kibana

The assignment lists **Elasticsearch and Kibana** specifically. The successful implementation used **Wazuh Indexer (OpenSearch-family) and Wazuh Dashboard**. The report must use these actual component names; it must **not** pretend to have installed Elasticsearch or Kibana. The instructor should confirm whether the replacement satisfies that rubric line. If an exact Elastic Stack build is mandatory, that remains separate work.

## Security boundaries

The web server and SSH tests used the VM loopback interface `127.0.0.1`. The Apache application was not intentionally made vulnerable. A Wazuh alert indicates a suspicious pattern, not necessarily execution of an exploit or compromise of a host.
