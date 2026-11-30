# Evidence and screenshot register

The following screenshots were taken during the live lab on 29 Nov 2026. Images have been organized using scenario-based naming. **Missing images should not be misrepresented as captured**; create the additional requested views from the original VM where possible.

| Linked capture | Evidence in this group |
|---|---|
| [Custom rule 100500](../evidence/S00_03_Integration_Rule_100500.png) | Working Wazuh dashboard, syslog-ng collection, initial custom-rule integration |
| [SSH correlation alert](../evidence/S01_02_SSH_Brute_Force_Rule_5712.png) | SSH invalid user rule 5710 and brute-force rule 5712 |
| [Denied sudo event](../evidence/S02_04_Unauthorized_Sudo_Terminal_5405.png) | Unauthorized sudo and Wazuh rule 5405 |
| [SQL injection alert](../evidence/S03_09_SQL_Injection_Dashboard.png) | Apache logs, SQL request log, SQL detection rule 31103 |
| [Path traversal event details](../evidence/S04_06_Path_Traversal_Details.png) | Path traversal detailed event, rule 31104 |
| [Three FIM rules](../evidence/S05_12_Complete_FIM_Dashboard.png) | Active FIM baseline, file modified rule 550, three-event dashboard |
| [Redacted notification](../evidence/S06_05_Automated_Security_Notification_REDACTED.png) | Delivered Gmail alert for a real rule-550 event (email redacted) |
| [Partial dashboard](../evidence/S07_05_Custom_Security_Dashboard_PARTIAL.png) | The four custom visualizations and combined dashboard |

## Requested supplementary screenshots (not yet provided in the conversation)

- An uncut full dashboard image, all four panels and dashboard title together, preferably with absolute time filter.
- A screenshot of the rule `31103` **expanded** document details, if required for the final report.
- A screenshot showing the Wazuh custom Gmail `<integration>` block with no secrets visible.
- Clear screenshot of `lab5test` denied sudo command and group membership, if not already saved locally.

## How to label evidence in the report

Each figure should have: identifier, short descriptive title, what the commands/test did, what the result proves, the rule ID (when applicable), and a limitation. Do not simply paste screenshots without interpretation.

## Personal-data minimization

The Gmail sender address in the captured mail screenshot has been masked. The local browser IP `192.168.210.129` and machine name `ubuntu-virtual-machine` remain visible in some local VM captures. Review all images for any private usernames, tokens, passwords or identifiable information before making a public repository.

## Historical Elastic analysis

- [Elasticsearch service active](../evidence/Elasticsearch_Service.png)
- [Kibana package installation](../evidence/Kibana_Installation.png)
- [Discover histogram](../evidence/Kibana_Discover.png)
- [Six-panel dashboard](../evidence/S08_42_Final_Security_Dashboard.png)
- [Combined service health](../evidence/S08_48_Stack_Health.png)
