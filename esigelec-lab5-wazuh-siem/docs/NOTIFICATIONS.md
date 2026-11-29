# Gmail email security notifications (Wazuh Integratord + Python)

This lab used the custom Python integration under `integrations/custom-gmail` to send alerts for rules `5712`, `5405`, `31103`, `31104`, `550`, `553`, and `554` through Gmail SMTP over TLS at `smtp.gmail.com:465`.

## Prerequisites and secret handling

A Gmail **App Password** requires an eligible account with 2-Step Verification. Do not use the normal Gmail password. Store credentials in a **local-only** `/var/ossec/etc/lab5/gmail.json` file; it is deliberately not included in this repository. Do not display or paste its contents into terminal output or screenshots.

```bash
sudo install -d -o root -g wazuh -m 750 /var/ossec/etc/lab5
sudo install -o root -g wazuh -m 640 /dev/null /var/ossec/etc/lab5/gmail.json
sudo nano /var/ossec/etc/lab5/gmail.json  # use integrations/gmail.example.json as shape
sudo chmod 640 /var/ossec/etc/lab5/gmail.json
sudo chown root:wazuh /var/ossec/etc/lab5/gmail.json
sudo stat -c '%a %U:%G %n' /var/ossec/etc/lab5/gmail.json
```

Copy the public script and set permissions:

```bash
sudo cp integrations/custom-gmail /var/ossec/integrations/custom-gmail
sudo chown root:wazuh /var/ossec/integrations/custom-gmail
sudo chmod 750 /var/ossec/integrations/custom-gmail
sudo python3 -m py_compile /var/ossec/integrations/custom-gmail
sudo -u wazuh /var/ossec/integrations/custom-gmail --test
```

After test email is received, merge the `<integration>` element from [`OSSEC_SNIPPETS.md`](../configs/wazuh/OSSEC_SNIPPETS.md), validate with `sudo /var/ossec/bin/wazuh-integratord -t` and `wazuh-analysisd -t`, and restart Wazuh Manager **only after tests pass**.

## Real-world event test

```bash
echo "LAB5_CONFIGURATION_STATUS=email_alert_test_$(date +%s)" | sudo tee /opt/lab5/fim/service.conf
sudo grep -A 6 'Rule: 550 ' /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Observed:** A real email with subject `[WAZUH SECURITY ALERT] Rule 550 - Level 7` was delivered following a FIM modification. Its body identified `/opt/lab5/fim/service.conf`, realtime mode and hash changes. The screenshot in this repository has the sender address redacted.

## Troubleshooting

- Connection: test TCP access to `smtp.gmail.com:465` from the VM.
- Auth failure: confirm the App Password and Gmail eligibility.
- Missing email: check Wazuh Integratord logs, rule filters, and Spam folder.
- Secret exposure: revoke the App Password immediately; rewrite Git history if committed.

**Limitations:** Sends email only when SMTP/network is reachable; no durable queuing or retry/backoff; susceptible to alert floods. Do not infer notifications were sent for all seven rules just because the FIM rule test worked.
