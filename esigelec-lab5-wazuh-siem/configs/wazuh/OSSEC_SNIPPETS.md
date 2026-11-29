# Wazuh Manager configuration snippets (not a complete ossec.conf)

**Do not replace `/var/ossec/etc/ossec.conf` with this file.** Back it up first and merge the following into the existing XML sections. Run validation commands before restarting the manager.

## Local text log sources

Inside an `<ossec_config>` section:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/lab5/security.log</location>
</localfile>
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>
<localfile>
  <log_format>apache</log_format>
  <location>/var/log/lab5/apache_access.log</location>
</localfile>
```

The Apache copy contains **raw Apache request lines without syslog headers** because the syslog-ng destination uses `template("${MESSAGE}\\n")`. Ensure Wazuh processes only one copy of each access log if duplicate events are not desired.

## Real-time file integrity monitoring

Inside the **existing** `<syscheck>` section, not in a second section:

```xml
<directories check_all="yes" realtime="yes" report_changes="yes">/opt/lab5/fim</directories>
```

Existing settings observed: FIM enabled, startup scan enabled, 43200-second scan interval. Wait for `Real-time file integrity monitoring started.` in `/var/ossec/logs/ossec.log` before changing the test file.

## Integration with Gmail

Inside `<ossec_config>`:

```xml
<integration>
  <name>custom-gmail</name>
  <rule_id>5712,5405,31103,31104,550,553,554</rule_id>
  <alert_format>json</alert_format>
</integration>
```

## Validation and restart

```bash
sudo /var/ossec/bin/wazuh-logcollector -t
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-syscheckd -t
sudo /var/ossec/bin/wazuh-integratord -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

If startup fails, inspect `sudo journalctl -u wazuh-manager -n 60 --no-pager` and `/var/ossec/logs/ossec.log`. Restore the backup if a new config is invalid, rather than reinstalling the stack.
