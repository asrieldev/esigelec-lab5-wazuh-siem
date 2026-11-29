# Wazuh dashboard and visualizations

Use **Wazuh → Explore → Visualize** with index pattern `wazuh-alerts-*`. Apply the DQL query below, with a consistent absolute range covering all experiments. A relative "Last 6 hours" window will eventually expire and show zero.

```text
rule.id: ("5712" OR "5405" OR "31103" OR "31104" OR "550" OR "553" OR "554")
```

## Four saved panels

| Name | Type | Metric | Bucket / field |
|---|---|---|---|
| LAB5 - Alerts by Attack Type | Horizontal bar | Count | Terms / `rule.description`; descending; top 10 |
| LAB5 - Severity Distribution | Donut | Count | Split slices / Terms / `rule.level` |
| LAB5 - Intrusion Detection Timeline | Line | Count | X-axis Date Histogram / `timestamp`; minimum minute |
| LAB5 - Total Security Alerts | Metric | Count | None |

From **Explore → Dashboards**, create `ESIGELEC LAB 5 — Network Security Monitoring & Anomaly Detection`, add the four saved visualizations, and arrange the metric at the top, two category charts in the middle, and the timeline below. Save the dashboard with a specific absolute time interval for reproducibility.

## Observed dashboard results

On 29 Nov 2026 the partial dashboard screenshot showed **9 alert records**, across seven rule categories. The rule distribution at that point was 2 modification, 2 unauthorized sudo, 1 each SQL injection, path traversal, SSH brute force, file addition and file deletion. Different relative windows yielded 8 or 9 — preserve the time window when reporting values.

## Screenshots

- [Attack distribution](../evidence/S07_01_Attack_Distribution.png): Horizontal terms chart.
- [Severity distribution](../evidence/S07_02_Severity_Distribution.png): Four severity levels in a donut chart.
- [Intrusion timeline](../evidence/S07_03_Intrusion_Timeline.png): Date Histogram time series.
- [Total alerts before the final capture](../evidence/S07_04_Total_Alerts_PreFinal.png): Count metric; ensure time range includes all events.
- [Combined security dashboard](../evidence/S07_05_Custom_Security_Dashboard_PARTIAL.png): Four-panel dashboard. Current uploaded screenshot partially cuts off top panels; replace it with an uncut, full-page capture for final submission.

**Limitation:** Dashboard chart counts are **not deduplicated**. Events arriving via both `journald` and `/var/log/auth.log` can count twice.
