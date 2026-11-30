# Kibana security dashboard

Elasticsearch and Kibana 8.19.26 run alongside the original Wazuh services on the Ubuntu lab VM. Elasticsearch serves HTTPS on loopback port 9201 and Kibana serves HTTP on port 5601. Filebeat delivers live Wazuh alerts to Wazuh Indexer. The Elastic dashboard reads a historical import in `lab5-wazuh-alerts`. Counts represent imported alert documents. A new Wazuh alert appears in the live Wazuh stack independently of this historical dataset.

## Back up and check the live installation

Run the following on the Ubuntu VM as the lab user. The script uses Python 3's standard library and prompts locally for Elastic credentials. An account needs read access to the lab index, cluster health monitoring, and permission to find and export relevant saved objects in Kibana's default space.

```sh
cd ~/lab5/elastic-kibana
python3 baseline.py
```

The script reads Kibana through loopback, exports the lab data view and matching saved objects with their references, validates the export summary, and records its SHA-256 digest. The export contains only objects already saved to the default space. A chart visible only in an open create-mode editor needs to be saved separately. Elasticsearch queries use the public HTTP CA certificate and verify the hostname. If the certificate directory requires elevated access, the script invokes `sudo cat` for that public certificate. Pass `--ca PATH` to use an already-readable copy.

Each invocation creates a new private directory under `~/lab5/elastic-kibana/runs/`. It contains the unmodified `saved-objects.ndjson`, `backup-summary.json`, and, after Elasticsearch verification, `verification.json`. The script makes read-only requests, checks all eight systemd services, and exits unsuccessfully if a count or service-health check fails. It checks the full index and the dashboard window independently. Run it again after saving the dashboard to create a fresh export.

## Dashboard settings and evidence checklist

Use the data view **ESIGELEC Lab 5 - Wazuh Alerts**, time field `@timestamp`, and the absolute interval from **29 November 2026 00:00:00.000** through **30 November 2026 23:59:59.999** in Europe/Paris. Store time with the dashboard. Its title is **ESIGELEC Lab 5 — Security Monitoring and Anomaly Detection**.

| Evidence filename | What the capture should show |
|---|---|
| S08_42_Final_Security_Dashboard.png | Saved dashboard title, absolute date range, and full layout |
| S08_43_Alerts_By_Severity.png | Donut grouped by observed Wazuh level, with count or legend visible |
| S08_44_Security_Timeline.png | Three-hour date histogram of records, labeled time and count axes |
| S08_45_Wazuh_Rule_Distribution.png | All observed rule IDs and their counts |
| S08_46_Total_Security_Alerts.png | Count of records for the dashboard interval |
| S08_47_Incident_Evidence_Table.png | Timestamp, rule, description, level, scenario, and available source or file fields |
| S08_48_Stack_Health.png | Observed Wazuh, Filebeat, syslog-ng, Apache, Elasticsearch and Kibana service health |

For scenario context see the repository's [detection summary](../../README.md#five-intrusion-scenarios). For the observed rule IDs, levels, counts and available fields in the historical index, consult the generated verification file. Each scenario, rule and level breakdown should independently sum to the full alert count.

## Reuse a completed export

In a compatible Kibana instance with the historical index available, open **Stack Management → Saved Objects → Import** and choose the final NDJSON. Review conflicts before choosing whether to replace any existing objects. Open the imported dashboard, inspect each panel, and compare its numbers with the source verification file. The export reproduces dashboard configuration. The alert documents reside in Elasticsearch.

[Elastic 8.19 saved objects guide](https://www.elastic.co/guide/en/kibana/8.19/managing-saved-objects.html)

## Rebuilding from the original chart

The [data-view backup](exports/original-data-view.ndjson) precedes the first dashboard save. The [one-panel backup](exports/one-panel-baseline.ndjson) preserves the original chart. The final dashboard rendered six panels on the VM. The [final dashboard export](exports/final-dashboard.ndjson) contains all six panels, the saved search and the data view. Kibana reported zero missing references.

On the original Kibana 8.19.26 VM, generate the two reviewable Console requests with the Node runtime bundled with Kibana:

```bash
cd ~/lab5/elastic-kibana
/usr/share/kibana/node/glibc-217/bin/node build-console.cjs one-panel-baseline.ndjson new-requests
```

The generator reads the installed sample panels and the exported lab data view. Run the evidence request first in Kibana Dev Tools, verify the returned search object, then run the dashboard request. The update includes the exported object's version. A conflict means the dashboard changed after the export. Inspect the current dashboard before reconciling. A fresh installation requires its own current one-panel export after importing the baseline. The generator does not write to Elasticsearch.
