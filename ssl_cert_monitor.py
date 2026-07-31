#!/usr/bin/env python
# ruff: noqa: UP017, UP041
"""SSL Certificate Expiration Monitor.

Checks SSL certificate validity on configured hosts and sends email
reminders when certificates are approaching expiration.

Usage:
    python scripts/ssl_cert_monitor.py
    python scripts/ssl_cert_monitor.py --config /path/to/config.yaml
    python scripts/ssl_cert_monitor.py --dry-run
    python scripts/ssl_cert_monitor.py --days 30
"""

import argparse
import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import json
import logging
from pathlib import Path
import smtplib
import socket
import ssl
import sys
from urllib.request import Request, urlopen

import yaml

logger = logging.getLogger(__name__)

DEFAULT_CONFIG = Path(__file__).parent / 'ssl_cert_monitor.yaml'
DEFAULT_WARNING_DAYS = 30
DEFAULT_CRITICAL_DAYS = 7
DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 10


def _connect_direct(host, port, timeout):
    """Establish a direct TCP connection to host:port."""
    return socket.create_connection((host, port), timeout=timeout)


def _connect_via_proxy(host, port, proxy, timeout):
    """Establish a TCP connection to host:port tunneled through an HTTP CONNECT proxy."""
    if ':' in proxy:
        proxy_host, proxy_port = proxy.rsplit(':', 1)
        proxy_port = int(proxy_port)
    else:
        proxy_host = proxy
        proxy_port = 3128

    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    connect_req = f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n'
    sock.sendall(connect_req.encode())

    response = sock.recv(4096).decode()
    status_line = response.split('\r\n')[0]
    if '200' not in status_line:
        sock.close()
        raise ConnectionError(f'Proxy CONNECT failed: {status_line}')

    return sock


def check_cert(host, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT, proxy=None):
    """Connect to host and retrieve SSL certificate details.

    Tries direct connection first. If that fails and a proxy is configured,
    retries through the proxy automatically.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        # Try direct connection first
        try:
            sock = _connect_direct(host, port, timeout)
        except (socket.timeout, socket.gaierror, OSError) as direct_err:
            if proxy:
                logger.debug(f'  Direct connection failed ({direct_err}), retrying via proxy...')
                sock = _connect_via_proxy(host, port, proxy, timeout)
            else:
                raise

        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert(binary_form=True)

        from cryptography import x509
        from cryptography.hazmat.backends import default_backend

        parsed = x509.load_der_x509_certificate(cert, default_backend())
        if hasattr(parsed, 'not_valid_after_utc'):
            not_after = parsed.not_valid_after_utc
            not_before = parsed.not_valid_before_utc
        else:
            not_after = parsed.not_valid_after.replace(tzinfo=datetime.timezone.utc)
            not_before = parsed.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        subject = parsed.subject.rfc4514_string()
        issuer = parsed.issuer.rfc4514_string()

        now = datetime.datetime.now(datetime.timezone.utc)
        days_remaining = (not_after - now).days

        return {
            'host': host,
            'port': port,
            'subject': subject,
            'issuer': issuer,
            'not_before': not_before.isoformat(),
            'not_after': not_after.isoformat(),
            'days_remaining': days_remaining,
            'expired': days_remaining < 0,
            'error': None,
        }
    except Exception as e:
        return {
            'host': host,
            'port': port,
            'error': str(e),
            'days_remaining': None,
            'expired': None,
        }


def load_config(config_path):
    """Load monitor configuration from YAML file."""
    path = Path(config_path)
    if not path.exists():
        logger.error(f'Config file not found: {path}')
        sys.exit(1)

    with open(path) as f:
        return yaml.safe_load(f)


def classify_results(results, warning_days, critical_days):
    """Classify cert check results into critical, warning, ok, and error buckets."""
    classified = {'critical': [], 'warning': [], 'ok': [], 'error': []}

    for result in results:
        if result['error']:
            classified['error'].append(result)
        elif result['expired'] or result['days_remaining'] <= critical_days:
            classified['critical'].append(result)
        elif result['days_remaining'] <= warning_days:
            classified['warning'].append(result)
        else:
            classified['ok'].append(result)

    return classified


def format_text_report(classified, warning_days, critical_days):
    """Format results into a plain-text report."""
    lines = []
    lines.append('=' * 60)
    lines.append('SSL CERTIFICATE EXPIRATION REPORT')
    lines.append(f'Generated: {datetime.datetime.now(datetime.timezone.utc).isoformat()}')
    lines.append(f'Warning threshold: {warning_days} days')
    lines.append(f'Critical threshold: {critical_days} days')
    lines.append('=' * 60)

    if classified['critical']:
        lines.append('')
        lines.append('🚨 CRITICAL (expired or expiring very soon):')
        lines.append('-' * 40)
        for r in classified['critical']:
            status = 'EXPIRED' if r['expired'] else f'{r["days_remaining"]} days remaining'
            lines.append(f'  {r["host"]}:{r["port"]} - {status}')
            lines.append(f'    Expires: {r["not_after"]}')
            lines.append(f'    Subject: {r["subject"]}')
            lines.append('')

    if classified['warning']:
        lines.append('')
        lines.append('⚠️  WARNING (expiring soon):')
        lines.append('-' * 40)
        for r in classified['warning']:
            lines.append(f'  {r["host"]}:{r["port"]} - {r["days_remaining"]} days remaining')
            lines.append(f'    Expires: {r["not_after"]}')
            lines.append(f'    Subject: {r["subject"]}')
            lines.append('')

    if classified['error']:
        lines.append('')
        lines.append('❌ ERRORS (could not check):')
        lines.append('-' * 40)
        for r in classified['error']:
            lines.append(f'  {r["host"]}:{r["port"]} - {r["error"]}')
            lines.append('')

    if classified['ok']:
        lines.append('')
        lines.append(f'✅ OK ({len(classified["ok"])} hosts with valid certs):')
        lines.append('-' * 40)
        for r in classified['ok']:
            lines.append(f'  {r["host"]}:{r["port"]} - {r["days_remaining"]} days remaining')

    lines.append('')
    lines.append('=' * 60)
    summary = (
        f'Summary: {len(classified["critical"])} critical, '
        f'{len(classified["warning"])} warning, '
        f'{len(classified["ok"])} ok, '
        f'{len(classified["error"])} errors'
    )
    lines.append(summary)
    lines.append('=' * 60)

    return '\n'.join(lines)


def format_html_report(classified, warning_days, critical_days):
    """Format results into an HTML email body."""
    html_parts = []
    html_parts.append('<html><body style="font-family: monospace; font-size: 14px;">')
    html_parts.append('<h2>SSL Certificate Expiration Report</h2>')
    html_parts.append(
        f'<p>Generated: {datetime.datetime.now(datetime.timezone.utc).isoformat()}<br>'
        f'Warning threshold: {warning_days} days | '
        f'Critical threshold: {critical_days} days</p>'
    )

    if classified['critical']:
        html_parts.append('<h3 style="color: red;">🚨 CRITICAL</h3>')
        html_parts.append('<table border="1" cellpadding="5" cellspacing="0">')
        html_parts.append('<tr><th>Host</th><th>Status</th><th>Expires</th><th>Subject</th></tr>')
        for r in classified['critical']:
            status = 'EXPIRED' if r['expired'] else f'{r["days_remaining"]} days'
            html_parts.append(
                f'<tr style="background-color: #ffcccc;">'
                f'<td>{r["host"]}:{r["port"]}</td>'
                f'<td><b>{status}</b></td>'
                f'<td>{r["not_after"]}</td>'
                f'<td>{r["subject"]}</td></tr>'
            )
        html_parts.append('</table>')

    if classified['warning']:
        html_parts.append('<h3 style="color: orange;">⚠️ WARNING</h3>')
        html_parts.append('<table border="1" cellpadding="5" cellspacing="0">')
        html_parts.append('<tr><th>Host</th><th>Days Left</th><th>Expires</th><th>Subject</th></tr>')
        for r in classified['warning']:
            html_parts.append(
                f'<tr style="background-color: #fff3cd;">'
                f'<td>{r["host"]}:{r["port"]}</td>'
                f'<td>{r["days_remaining"]}</td>'
                f'<td>{r["not_after"]}</td>'
                f'<td>{r["subject"]}</td></tr>'
            )
        html_parts.append('</table>')

    if classified['error']:
        html_parts.append('<h3 style="color: gray;">❌ Connection Errors</h3>')
        html_parts.append('<table border="1" cellpadding="5" cellspacing="0">')
        html_parts.append('<tr><th>Host</th><th>Error</th></tr>')
        for r in classified['error']:
            html_parts.append(
                f'<tr><td>{r["host"]}:{r["port"]}</td><td>{r["error"]}</td></tr>'
            )
        html_parts.append('</table>')

    if classified['ok']:
        html_parts.append(f'<h3 style="color: green;">✅ OK ({len(classified["ok"])} hosts)</h3>')
        html_parts.append('<table border="1" cellpadding="5" cellspacing="0">')
        html_parts.append('<tr><th>Host</th><th>Days Left</th><th>Expires</th></tr>')
        for r in classified['ok']:
            html_parts.append(
                f'<tr><td>{r["host"]}:{r["port"]}</td>'
                f'<td>{r["days_remaining"]}</td>'
                f'<td>{r["not_after"]}</td></tr>'
            )
        html_parts.append('</table>')

    summary = (
        f'<p><b>Summary:</b> {len(classified["critical"])} critical, '
        f'{len(classified["warning"])} warning, '
        f'{len(classified["ok"])} ok, '
        f'{len(classified["error"])} errors</p>'
    )
    html_parts.append(summary)
    html_parts.append('</body></html>')

    return '\n'.join(html_parts)


def send_email(smtp_config, recipients, subject, text_body, html_body):
    """Send the report via email using SMTP."""
    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = smtp_config['from']
    msg['To'] = ', '.join(recipients)

    msg.attach(MIMEText(text_body, 'plain'))
    msg.attach(MIMEText(html_body, 'html'))

    host = smtp_config.get('host', 'localhost')
    port = smtp_config.get('port', 25)
    use_tls = smtp_config.get('tls', False)
    username = smtp_config.get('username')
    password = smtp_config.get('password')

    with smtplib.SMTP(host, port, timeout=30) as server:
        if use_tls:
            server.starttls()
        if username and password:
            server.login(username, password)
        server.sendmail(smtp_config['from'], recipients, msg.as_string())


def send_slack_webhook(webhook_url, text_body):
    """Send a notification to Slack via incoming webhook."""
    payload = json.dumps({'text': text_body}).encode('utf-8')
    req = Request(webhook_url, data=payload, headers={'Content-Type': 'application/json'})
    urlopen(req, timeout=15)
    logger.info('Slack notification sent')


def get_recipients_for_host(host_entry, contacts):
    """Resolve which contacts should be notified for a given host.

    Supports both direct emails and contact key lookups:
        notify: [alice@example.com, bob]  # alice is direct, bob is a contacts key
    """
    notify_keys = host_entry.get('notify', [])
    if isinstance(notify_keys, str):
        notify_keys = [notify_keys]

    recipients = set()
    for key in notify_keys:
        if '@' in key:
            recipients.add(key)
        elif key in contacts:
            contact = contacts[key]
            if isinstance(contact, str):
                recipients.add(contact)
            elif isinstance(contact, list):
                recipients.update(contact)
            elif isinstance(contact, dict) and 'email' in contact:
                recipients.add(contact['email'])
    return list(recipients)


def main():
    parser = argparse.ArgumentParser(
        description='SSL Certificate Expiration Monitor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                          # Run with default config
  %(prog)s --config my_hosts.yaml   # Use custom config
  %(prog)s --dry-run                # Check certs but don't send emails
  %(prog)s --days 14                # Override warning threshold to 14 days
  %(prog)s --json                   # Output results as JSON
  %(prog)s --notify-all             # Send report even if everything is OK
        """,
    )
    parser.add_argument(
        '--config', '-c',
        default=DEFAULT_CONFIG,
        help=f'Path to config YAML (default: {DEFAULT_CONFIG})',
    )
    parser.add_argument(
        '--dry-run', '-n',
        action='store_true',
        help='Check certificates but do not send notifications',
    )
    parser.add_argument(
        '--days', '-d',
        type=int,
        default=None,
        help='Override warning threshold (days before expiry)',
    )
    parser.add_argument(
        '--critical-days',
        type=int,
        default=None,
        help='Override critical threshold (days before expiry)',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        help='Output results as JSON',
    )
    parser.add_argument(
        '--notify-all',
        action='store_true',
        help='Send notifications even if all certs are OK',
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose logging',
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s',
    )

    config = load_config(args.config)

    warning_days = args.days or config.get('warning_days', DEFAULT_WARNING_DAYS)
    critical_days = args.critical_days or config.get('critical_days', DEFAULT_CRITICAL_DAYS)
    hosts = config.get('hosts', [])
    contacts = config.get('contacts', {})
    smtp_config = config.get('smtp', {})
    slack_webhook = config.get('slack_webhook')
    proxy = config.get('ipv6_proxy')

    if not hosts:
        logger.error('No hosts configured. Add hosts to your config file.')
        sys.exit(1)

    logger.info(f'Checking {len(hosts)} hosts (warn={warning_days}d, critical={critical_days}d)')

    results = []
    for entry in hosts:
        if isinstance(entry, str):
            host, port = entry, DEFAULT_PORT
            entry = {'host': host, 'port': port}
        else:
            host = entry['host']
            port = entry.get('port', DEFAULT_PORT)

        logger.info(f'Checking {host}:{port}...')
        host_proxy = entry.get('proxy', proxy)
        result = check_cert(host, port, proxy=host_proxy)
        result['notify'] = entry.get('notify', [])
        result['label'] = entry.get('label', host)
        results.append(result)

        if result['error']:
            logger.warning(f'  ERROR: {result["error"]}')
        elif result['expired']:
            logger.warning(f'  EXPIRED! (expired {abs(result["days_remaining"])} days ago)')
        else:
            logger.info(f'  {result["days_remaining"]} days remaining')

    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return

    classified = classify_results(results, warning_days, critical_days)
    text_report = format_text_report(classified, warning_days, critical_days)
    html_report = format_html_report(classified, warning_days, critical_days)

    print(text_report)

    needs_notification = classified['critical'] or classified['warning'] or classified['error']
    if args.dry_run:
        logger.info('Dry run - skipping notifications')
        if needs_notification:
            logger.info('Would have notified about issues above')
        return

    if not needs_notification and not args.notify_all:
        logger.info('All certificates OK - no notifications needed')
        return

    # Build per-recipient result lists so each person only sees their hosts
    global_recipients = config.get('global_notify', [])
    if isinstance(global_recipients, str):
        global_recipients = [global_recipients]

    recipient_results = {}
    affected_results = []
    for bucket in ('critical', 'warning', 'error'):
        affected_results.extend(classified[bucket])

    if args.notify_all and not affected_results:
        affected_results = classified['ok']

    for result in affected_results:
        host_recipients = get_recipients_for_host(
            {'notify': result.get('notify', [])}, contacts
        )
        all_for_host = set(host_recipients) | set(global_recipients)
        for recipient in all_for_host:
            recipient_results.setdefault(recipient, []).append(result)

    # Send a tailored email per recipient with only their hosts
    if recipient_results and smtp_config:
        email_errors = []
        for recipient, results_for_recipient in recipient_results.items():
            r_classified = classify_results(results_for_recipient, warning_days, critical_days)
            r_text = format_text_report(r_classified, warning_days, critical_days)
            r_html = format_html_report(r_classified, warning_days, critical_days)

            subject_prefix = '🚨 ' if r_classified['critical'] else '⚠️ '
            subject = f'{subject_prefix}SSL Cert Monitor: '
            subject += (
                f'{len(r_classified["critical"])} critical, '
                f'{len(r_classified["warning"])} warning'
            )

            try:
                send_email(smtp_config, [recipient], subject, r_text, r_html)
            except Exception as e:
                email_errors.append(str(e))

        if email_errors:
            logger.error(f'Failed to send {len(email_errors)} email(s)')
        else:
            logger.info('Email notifications sent successfully')
    elif recipient_results and not smtp_config:
        logger.warning('Recipients configured but no SMTP settings - skipping email')

    if slack_webhook:
        try:
            send_slack_webhook(slack_webhook, text_report)
        except Exception as e:
            logger.error(f'Failed to send Slack notification: {e}')


if __name__ == '__main__':
    main()
