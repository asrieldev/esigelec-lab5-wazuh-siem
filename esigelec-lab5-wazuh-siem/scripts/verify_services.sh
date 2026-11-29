#!/usr/bin/env bash
set -u
printf '%-20s %-12s\n' 'SERVICE' 'STATE'
for svc in wazuh-manager wazuh-indexer wazuh-dashboard filebeat syslog-ng apache2 ssh; do
  state=$(systemctl is-active "$svc" 2>/dev/null || true)
  printf '%-20s %-12s\n' "$svc" "$state"
done
printf '\nMonitored lab files (metadata only):\n'
for f in /var/log/lab5/security.log /var/log/lab5/apache_access.log /var/log/auth.log /opt/lab5/fim/service.conf; do
  if [[ -e "$f" ]]; then ls -l "$f"; else printf 'MISSING: %s\n' "$f"; fi
done
