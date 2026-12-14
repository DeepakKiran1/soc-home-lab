#!/usr/bin/env python3
"""
Wazuh Alert Enricher & Notifier
Reads Wazuh alerts.json, enriches public source IPs via AbuseIPDB,
and sends high-severity alerts to Telegram (or stdout).
"""

import ipaddress
import json
import os
import urllib.parse
import urllib.request

ALERTS_FILE = os.getenv("WAZUH_ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json")
MIN_LEVEL = int(os.getenv("MIN_ALERT_LEVEL", "7"))
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


def is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return True


def check_abuseipdb(ip_str: str) -> str:
    if is_private_ip(ip_str):
        return "Internal/Lab IP (skipped external lookup)"
    if not ABUSEIPDB_KEY:
        return "No ABUSEIPDB_API_KEY set"

    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip_str)}&maxAgeInDays=90"
    req = urllib.request.Request(
        url,
        headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))["data"]
        return f"Abuse Score: {data['abuseConfidenceScore']}% | Country: {data.get('countryCode', 'N/A')} | Reports: {data['totalReports']}"


def send_telegram(message: str) -> None:
    if not (TELEGRAM_TOKEN and TELEGRAM_CHAT_ID):
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    payload = urllib.parse.urlencode({"chat_id": TELEGRAM_CHAT_ID, "text": message}).encode()
    urllib.request.urlopen(urllib.request.Request(url, data=payload), timeout=10)


def process_alerts(limit: int = 20) -> None:
    if not os.path.exists(ALERTS_FILE):
        print(f"Alerts file not found: {ALERTS_FILE}")
        return

    with open(ALERTS_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()[-200:]

    matched = 0
    for line in reversed(lines):
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue

        rule = alert.get("rule", {})
        level = rule.get("level", 0)
        srcip = alert.get("data", {}).get("srcip")

        if level >= MIN_LEVEL and srcip:
            mitre = ", ".join(rule.get("mitre", {}).get("id", [])) or "N/A"
            intel = check_abuseipdb(srcip)
            summary = (
                f"[Wazuh Level {level}] {rule.get('description', 'Alert')}\n"
                f"Agent: {alert.get('agent', {}).get('name', 'unknown')} | "
                f"Source IP: {srcip} | MITRE: {mitre}\n"
                f"Intel: {intel}"
            )
            print(summary)
            print("-" * 50)
            send_telegram(summary)
            matched += 1
            if matched >= limit:
                break


if __name__ == "__main__":
    process_alerts()
