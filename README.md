# SSL Certificate Expiration Monitor

A lightweight Python tool that checks SSL certificate validity on configured hosts and sends email/Slack reminders when certificates are approaching expiration.

## Quick Start

```bash
# 1. Install dependencies
pip install cryptography pyyaml

# On RHEL/CentOS:
dnf install python3-cryptography python3-pyyaml

# 2. Copy and edit the config
cp ssl_cert_monitor.yaml.example ssl_cert_monitor.yaml
vim ssl_cert_monitor.yaml

# 3. Dry-run to see results without sending emails
python3 ssl_cert_monitor.py --dry-run

# 4. Run for real (sends notifications if certs are expiring)
python3 ssl_cert_monitor.py
```

## Features

- Checks SSL/TLS certificates on any host:port
- Classifies results as **critical**, **warning**, or **ok** based on configurable thresholds
- Per-host notification lists (only alert relevant people)
- Supports direct email addresses or named contact keys in `notify`
- Email notifications via SMTP (HTML + plain text)
- Optional Slack webhook notifications
- JSON output mode for integration with other tools
- `--dry-run` mode for safe testing

## Configuration

Edit `ssl_cert_monitor.yaml`:

```yaml
warning_days: 30      # Warn when cert expires within 30 days
critical_days: 7      # Critical when within 7 days

# Optional: define reusable contact keys
contacts:
  teamlead:
    email: lead@example.com
    name: Team Lead

# Always notified regardless of host
global_notify:
  - admin@example.com

smtp:
  host: smtp.example.com
  port: 25
  from: ssl-monitor@example.com

hosts:
  - host: myserver.example.com
    label: My Server
    notify: [alice@example.com, teamlead]  # direct emails or contact keys
```

### Notify Syntax

The `notify` field supports both direct emails and contact keys:

```yaml
notify: [alice@example.com]           # direct email
notify: [teamlead]                     # looked up in contacts section
notify: [alice@example.com, teamlead]  # mix of both
```

## CLI Options

| Option | Description |
|--------|-------------|
| `--config`, `-c` | Path to YAML config (default: `ssl_cert_monitor.yaml` in same directory) |
| `--dry-run`, `-n` | Check certs but skip notifications |
| `--days`, `-d` | Override warning threshold |
| `--critical-days` | Override critical threshold |
| `--json` | Output raw results as JSON |
| `--notify-all` | Send report even if all certs are healthy |
| `--verbose`, `-v` | Enable debug logging |

## Scheduling with Cron

Run daily at 8 AM:

```cron
0 8 * * * cd /root/ssl_cert_monitor && python3 ssl_cert_monitor.py >> /var/log/ssl_cert_monitor.log 2>&1
```

Run weekly on Monday:

```cron
0 8 * * 1 cd /root/ssl_cert_monitor && python3 ssl_cert_monitor.py
```

## Scheduling with systemd Timer

Create `/etc/systemd/system/ssl-cert-monitor.service`:

```ini
[Unit]
Description=SSL Certificate Expiration Monitor

[Service]
Type=oneshot
WorkingDirectory=/root/ssl_cert_monitor
ExecStart=/usr/bin/python3 ssl_cert_monitor.py
```

Create `/etc/systemd/system/ssl-cert-monitor.timer`:

```ini
[Unit]
Description=Run SSL cert monitor daily

[Timer]
OnCalendar=*-*-* 08:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable:

```bash
systemctl daemon-reload
systemctl enable --now ssl-cert-monitor.timer
```

## Example Output

```
============================================================
SSL CERTIFICATE EXPIRATION REPORT
Generated: 2026-07-31T09:30:00+00:00
Warning threshold: 30 days
Critical threshold: 7 days
============================================================

🚨 CRITICAL (expired or expiring very soon):
----------------------------------------
  ipa.example.com:443 - 3 days remaining
    Expires: 2026-08-03T12:00:00+00:00
    Subject: CN=ipa.example.com

⚠️  WARNING (expiring soon):
----------------------------------------
  ad.example.com:636 - 22 days remaining
    Expires: 2026-08-22T00:00:00+00:00
    Subject: CN=ad.example.com

✅ OK (2 hosts with valid certs):
----------------------------------------
  satellite.example.com:443 - 340 days remaining
  capsule01.example.com:443 - 340 days remaining

============================================================
Summary: 1 critical, 1 warning, 2 ok, 0 errors
============================================================
```

## Dependencies

- Python 3.6+
- `cryptography`
- `pyyaml`

## License

MIT
