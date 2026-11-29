# Installation and configuration — single VM

## Prerequisites

- VMware Workstation or equivalent; Ubuntu 22.04.5 LTS `x86_64` (actual environment).
- 4 vCPUs, ~8 GiB RAM, 60 GiB virtual disk; working NAT internet connectivity.
- Root / sudo access to the isolated lab VM.
- Existing production configurations must be backed up before editing.

## 1. Update packages and verify environment

```bash
lsb_release -a; uname -m; free -h; df -h /; ip -4 addr show
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y curl wget git nano openssh-server
```

## 2. Install Wazuh all-in-one

The lab installed **Wazuh 4.14.11** with the version 4.14 assistant:

```bash
mkdir -p ~/lab5 && cd ~/lab5
curl -fsSLo wazuh-install.sh https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
```

Save the generated `admin` password somewhere private; never commit install archives (`wazuh-install-files.tar`) or certificate material. Access `https://<VM_IP>` from your Windows host and acknowledge only the expected local self-signed certificate.

**Observed troubleshooting:** Initial installation aborted at Dashboard because another `apt-get` process held `/var/lib/dpkg/lock-frontend`. Do not delete the lock or kill an active package update; inspect `ps` and `fuser`, wait for the other process, and rerun after package management is idle.

## 3. Configure syslog-ng

Installing `syslog-ng-core` removes the default `rsyslog` package in this Ubuntu environment. Back up any existing custom logging settings first.

```bash
sudo apt install -y syslog-ng-core
sudo install -m 644 configs/syslog-ng/lab5.conf /etc/syslog-ng/conf.d/lab5.conf
sudo install -m 644 configs/syslog-ng/lab5-apache.conf /etc/syslog-ng/conf.d/lab5-apache.conf
sudo syslog-ng --syntax-only
sudo systemctl enable --now syslog-ng
sudo systemctl restart syslog-ng
logger -T -n 127.0.0.1 -P 5514 -t LAB5 'LAB5_TEST_EVENT Syslog-ng pipeline test'
sudo tail -n 3 /var/log/lab5/security.log
```

The Ubuntu version displayed a legacy syslog-ng configuration-format warning during syntax validation, but no syntax error. Address this separately if necessary; do not treat warnings as successful error remediation.

## 4. Install Apache for request logging

```bash
sudo apt install -y apache2
sudo systemctl enable --now apache2
curl -I http://127.0.0.1/
curl -s -o /dev/null -w 'HTTP status: %{http_code}\n' 'http://127.0.0.1/?lab5=collector_check'
sudo tail -n 3 /var/log/lab5/apache_access.log
```

Apache writes `/var/log/apache2/access.log`. The syslog-ng file source and message-only destination create `/var/log/lab5/apache_access.log` without adding a syslog prefix, allowing the Wazuh `apache` decoder to parse the line.

## 5. Configure Wazuh log monitoring, custom rule, and FIM

1. `sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.backup-before-lab5`
2. Merge the snippets in [OSSEC_SNIPPETS.md](../configs/wazuh/OSSEC_SNIPPETS.md) into the existing proper XML sections.
3. Copy the custom test rule: `sudo install -m 640 rules/lab5_rules.xml /var/ossec/etc/rules/lab5_rules.xml`
4. Validate before any restart:

```bash
sudo /var/ossec/bin/wazuh-logcollector -t
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-syscheckd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

The monitored FIM directory is `/opt/lab5/fim`. Set it up **before restarting**:

```bash
sudo mkdir -p /opt/lab5/fim
echo 'LAB5_CONFIGURATION_STATUS=normal' | sudo tee /opt/lab5/fim/service.conf
sudo chmod 644 /opt/lab5/fim/service.conf
```

After restart, check `/var/ossec/logs/ossec.log` for FIM baseline scan completion and `Real-time file integrity monitoring started.` prior to editing `service.conf`.

**Observed troubleshooting:** On one restart the Manager timed out, causing the Dashboard to report an offline API (`127.0.0.1:55000`). A backup restored service. Do not assume a configuration syntax error solely from a timeout; collect service and Wazuh logs and compare configs.

## 6. Confirm security ingestion

```bash
logger -T -n 127.0.0.1 -P 5514 -t LAB5 'LAB5_TEST_EVENT Wazuh integration successful'
sudo grep -A 4 'Rule: 100500' /var/ossec/logs/alerts/alerts.log | tail -n 12
```

In Wazuh Dashboard → Threat Hunting → Events, filter `rule.id: "100500"`. This rule proves the technical pipeline works but is **not** counted as a real intrusion scenario.

## 7. Configured services

```bash
bash scripts/verify_services.sh
```

Only run attack simulations from [SCENARIOS.md](SCENARIOS.md) against your own VM.
