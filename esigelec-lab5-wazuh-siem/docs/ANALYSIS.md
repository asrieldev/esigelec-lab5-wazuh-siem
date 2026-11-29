# Results, security interpretation, limitations and future work

## Key observations

1. **Detection correlation:** Rule `5712` identified a burst of failed SSH logins from the same loopback IP. Its significance is the temporal correlation, not just individual failures.
2. **Access control:** Rule `5405` recorded the denied sudo command. The command `/usr/bin/id` was not executed as root by the restricted user.
3. **Web pattern detection:** Rules `31103` and `31104` reported suspicious HTTP request signatures even though Apache returned `404` and no database or restricted file was accessed.
4. **Integrity:** Wazuh FIM's realtime alert for `service.conf` reported file size 33→44 bytes and changed checksums; separate rules recorded new and deleted files.
5. **Alert delivery:** The Gmail custom integration sent a real security notification for rule `550`, including file path, severity and event content.
6. **Visualization:** The final custom dashboard combined count, attack categories, severity distribution and time series.

## Major limitations

- The deployment substituted Wazuh Indexer/Dashboard for the handout's Elasticsearch/Kibana. Exact-tool rubric compliance needs instructor confirmation.
- All test traffic was local (`127.0.0.1`); this was not a distributed network test or a proof of prevention.
- `rule 31103` and `rule 31104` show request pattern matches, not a successful SQL injection or path traversal exploit.
- The default Apache welcome page was used, not a vulnerable application.
- Duplicate log ingestion (`auth.log` + `journald`) produced two sudo alerts for one test event; chart counts overstate distinct incidents without deduplication.
- Gmail SMTP requires outbound connectivity and valid app credentials; no queue, throttling or retry.
- No active blocking/IPS action was demonstrated. Wazuh acted as a detection/monitoring system.
- The single-VM configuration is a lab demonstration, not high-availability production architecture.
- Raw normal log records were retained locally and filtered alert records were indexed; full raw-log indexing was not proven.

## Improvements

- Use unique event IDs or normalization to deduplicate alert sources.
- Replace simulated localhost traffic with authorized separate attacker and target VMs on an isolated network.
- Add Suricata with Wazuh network telemetry if more IDS coverage is required.
- Add a non-vulnerable app and log events from realistic application error handling, avoiding unsafe live targets.
- Protect Gmail credentials with proper secret management and implement a robust notification queue, throttling and retry.
- Use snapshots, automated config validation, regression tests and alert-rule unit tests.
- Agree on exact Elasticsearch/Kibana compliance with the instructor.

## Conclusion

The demonstrated laboratory achieved functional collection, detection, search, visualization and one real automated email-notification test across five controlled intrusion scenarios. It does not claim successful exploitation, intrusion prevention, production readiness, or exact Elastic Stack deployment.
