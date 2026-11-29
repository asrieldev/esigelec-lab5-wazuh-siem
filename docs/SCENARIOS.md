# Five intrusion scenarios — reproducible, local-only

> **Safety and scope:** Run commands **only on your own isolated Ubuntu lab VM**. An intrusion scenario here means an intentional controlled attempt or local tamper used to validate monitoring. Record command output, raw logs, Wazuh alert, Dashboard view and interpretation.

## Scenario 1 — SSH brute force against a nonexistent user

**Goal:** Correlate repeated failed SSH authentication from one source into rule `5712` (level 10). OpenSSH must be active and password authentication available.

```bash
sudo systemctl is-active ssh
sudo sshd -T | grep '^passwordauthentication'
# Repeat manually ~8-10 times within two minutes, entering a wrong test password each time:
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password \
  -o NumberOfPasswordPrompts=1 lab5_fakeuser@127.0.0.1
# Review authentic system logs:
sudo grep 'lab5_fakeuser' /var/log/auth.log | tail -n 25
sudo grep -A 5 'Rule: 5712 ' /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Observed:** Rule `5710` reported an invalid login user; rule `5712` reported correlated brute-force attempts. Dashboard query: `rule.id: "5712"`. The 4 records previously displayed for rule 5710 included repeat log source information and were not four distinct SSH sessions.

## Scenario 2 — Unauthorized sudo (denied privilege escalation)

**Goal:** An unprivileged user attempts a privileged command and receives `user NOT in sudoers`.

```bash
sudo useradd -m -s /bin/bash lab5test  # Skip if account already exists
sudo passwd lab5test                 # Temporary lab password; never publish
id -nG lab5test                     # Must NOT include 'sudo'
sudo -iu lab5test
sudo /usr/bin/id                     # Enter lab5test password; command is denied
exit
sudo grep 'NOT in sudoers' /var/log/auth.log | tail -n 10
sudo grep -A 7 'Rule: 5405 ' /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Observed:** Rule `5405` (level 5) generated the description `Unauthorized user attempted to use sudo.` The OS denied the request. Both `auth.log` and `journald` produced records of one event, therefore count alerts carefully.

## Scenario 3 — SQL-like HTTP request

**Goal:** Detect a suspicious SQL token sequence in the URL request line using built-in rule `31103` (level 7). The web endpoint is deliberately nonexistent; no database exploitation was attempted.

```bash
curl -s -o /dev/null -w 'HTTP status: %{http_code}\n' \
  'http://127.0.0.1/users/?id=SELECT+*+FROM+users'
sudo grep 'SELECT' /var/log/lab5/apache_access.log | tail -n 5
sudo grep -A 6 'Rule: 31103 ' /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Observed:** Apache returned `404`; Wazuh still alerted `SQL injection attempt.` Query: `rule.id: "31103"`. This verifies pattern recognition, not a successful attack.

## Scenario 4 — Web path traversal attempt

**Goal:** Detect `../` traversal tokens via built-in rule `31104` (level 6) on a localhost test path.

```bash
curl --path-as-is -s -o /dev/null -w 'HTTP status: %{http_code}\n' \
  'http://127.0.0.1/lab5-path-test?file=../../etc/passwd'
sudo grep 'lab5-path-test' /var/log/lab5/apache_access.log | tail -n 5
sudo grep -A 6 'Rule: 31104 ' /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Observed:** A `404` HTTP response; Wazuh alert `Common web attack.` No evidence that `/etc/passwd` was read. Query: `rule.id: "31104"`.

## Scenario 5 — Real-time file integrity modification, addition and deletion

**Goal:** Detect unexpected changes to a dedicated test configuration with file-integrity hashes and diff evidence. Add real-time FIM rule to the existing `<syscheck>` section and wait for initial baseline scan to complete (see installation guide).

```bash
cat /opt/lab5/fim/service.conf
# Controlled modification:
echo 'LAB5_CONFIGURATION_STATUS=unexpected_change' | sudo tee /opt/lab5/fim/service.conf
# Controlled creation:
echo 'LAB5_UNEXPECTED_FILE=test' | sudo tee /opt/lab5/fim/unexpected.conf
# Check creation alert BEFORE removing the file:
sudo grep -A 5 'Rule: 554 ' /var/ossec/logs/alerts/alerts.log | tail -n 15
# Controlled deletion:
sudo rm /opt/lab5/fim/unexpected.conf
sudo grep -E '^Rule: (550|553|554) ' /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Observed:** Rule `550` (level 7) reported `service.conf` modified, realtime, size 33→44 and changed MD5/SHA-1/SHA-256; rule `554` (level 5) added; rule `553` (level 7) deleted. Dashboard query: `rule.id: ("550" OR "553" OR "554")`.

## Common dashboard query (all five scenarios)

```text
rule.id: ("5712" OR "5405" OR "31103" OR "31104" OR "550" OR "553" OR "554")
```

Choose a time window covering **29 Nov 2026 evening, CET**, including the final email-triggering FIM event. Preserve exact alert timestamps and do not infer unique attacks from raw alert counts.
