# Master-level technical report outline

Suggested title: **Anomaly Detection and Security Log Management with Wazuh and syslog-ng: Deployment, Five Controlled Intrusion Scenarios and Automated Response**

1. **Cover and abstract:** Course, author, date, one-paragraph aims and verified outcomes.
2. **Introduction:** SIEM/IDS objective, security problem and scope restrictions.
3. **Requirements and architecture:** Lab rubric mapping, topology diagram, actual Wazuh component choices and the separate Elastic historical import.
4. **Methodology:** VMware VM resources, OS version, Wazuh/syslog-ng/Apache versions, deployment decisions, test constraints, logging/detection pipeline.
5. **Deployment and integration:** Install Wazuh; collect syslog-ng / Apache / SSH; localfile decoder; FIM; custom `100500` pipeline test; screenshots with explanation.
6. **Five scenarios:** For each: attack hypothesis, expected indicators, procedure, raw evidence, detector/rule, result and interpretation, limitations.
7. **Alert notifications:** Integration design, credential protection, Gmail SMTP, actual rule 550 email screenshot and result.
8. **Visualization and alert management:** Four-chart dashboard, filters, time ranges, event counts versus unique intrusions.
9. **Testing and troubleshooting:** `apt` lock, Manager restart timeout, recovery; screenshot traceability.
10. **Discussion:** false positives, duplicates, latency, no active blocking, security and scalability limitations, exact-product caveat.
11. **Conclusion and future work:** validated capabilities and recommendations.
12. **References and appendix:** official documentation, selected sanitized configs, screenshots, commands, GitHub link.

## Figure-caption pattern

**Figure S05-09 — Real-time integrity alert after controlled modification.** Wazuh FIM flagged `/opt/lab5/fim/service.conf` with rule `550` (severity 7) and recorded before/after hashes and file-size changes. This proves detection of the supervised modification, but not prevention or attacker attribution.

## Rubric crosswalk

- **Deployment:** installation and components, syslog-ng configuration, indexing/visualization integration.
- **Functionality:** five scenario descriptions, priority logs, dashboard analyses, actual notification.
- **GitHub documentation:** clear structure, installation guide, scenario replay, evidence index, limits, analysis.
- **Bonus:** custom dashboard, Gmail alert script, Mermaid architecture diagram.

Do **not** fabricate Elasticsearch or Kibana deployment, missing screenshots, network attack source IPs, or success of tests not yet performed.
