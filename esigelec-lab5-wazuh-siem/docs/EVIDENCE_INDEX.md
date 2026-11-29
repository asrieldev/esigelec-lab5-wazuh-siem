# Evidence and screenshot register

The following screenshots were taken during the live lab on 29 Nov 2026. Images have been organized using scenario-based naming. **Missing images should not be misrepresented as captured**; create the additional requested views from the original VM where possible.

| File / prefix | Expected proof |
|---|---|
| `S00_*` | Working Wazuh dashboard, syslog-ng collection, initial custom-rule integration |
| `S01_*` | SSH invalid user rule 5710 and brute-force rule 5712 |
| `S02_*` | Unauthorized sudo and Wazuh rule 5405 |
| `S03_*` | Apache logs, SQL request log, SQL detection rule 31103 |
| `S04_*` | Path traversal detailed event, rule 31104 |
| `S05_*` | Active FIM baseline, file modified rule 550, three-event dashboard |
| `S06_*` | Delivered Gmail alert for a real rule-550 event (email redacted) |
| `S07_*` | The four custom visualizations and combined dashboard |

## Requested supplementary screenshots (not yet provided in the conversation)

- An uncut full dashboard image, all four panels and dashboard title together, preferably with absolute time filter.
- A screenshot of the rule `31103` **expanded** document details, if required for the final report.
- A screenshot showing the Wazuh custom Gmail `<integration>` block with no secrets visible.
- Clear screenshot of `lab5test` denied sudo command and group membership, if not already saved locally.

## How to label evidence in the report

Each figure should have: identifier, short descriptive title, what the commands/test did, what the result proves, the rule ID (when applicable), and a limitation. Do not simply paste screenshots without interpretation.

## Personal-data minimization

The Gmail sender address in the captured mail screenshot has been masked. The local browser IP `192.168.210.129` and machine name `ubuntu-virtual-machine` remain visible in some local VM captures. Review all images for any private usernames, tokens, passwords or identifiable information before making a public repository.
