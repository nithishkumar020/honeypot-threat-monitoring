#!/usr/bin/env python3
"""Analyze Cowrie JSON logs: stats, rule-based detections, MITRE mapping, Markdown report.

Usage:
  python scripts/analyze.py data/logs/cowrie.json
  python scripts/analyze.py data/sample/cowrie_sample.json --enrich   # AbuseIPDB + GeoIP
"""
import argparse, json, os, re, sys, time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def load_events(path):
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def apply_rules(events, rules):
    """Return list of detections: dict(rule, src_ip, detail, time)."""
    hits = []
    for rule in rules:
        t = rule["type"]
        if t == "match":
            for e in events:
                if e.get("eventid") == rule["event"]:
                    hits.append(dict(rule=rule, src_ip=e.get("src_ip"), time=e.get("timestamp"),
                                     detail=f'{e.get("username")}/{e.get("password")}'))
        elif t == "command_regex":
            rx = re.compile(rule["pattern"], re.I)
            for e in events:
                if e.get("eventid") == "cowrie.command.input" and rx.search(e.get("input", "")):
                    hits.append(dict(rule=rule, src_ip=e.get("src_ip"), time=e.get("timestamp"),
                                     detail=e.get("input", "")[:120]))
        elif t == "threshold":
            buckets = defaultdict(list)
            for e in events:
                if e.get("eventid") == rule["event"]:
                    buckets[e.get(rule["group_by"])].append(parse_ts(e["timestamp"]))
            win, thr = rule["window_seconds"], rule["threshold"]
            for key, times in buckets.items():
                times.sort()
                j = 0
                for i in range(len(times)):
                    while times[i] - times[j] > win:
                        j += 1
                    if i - j + 1 >= thr:
                        hits.append(dict(rule=rule, src_ip=key, time=None,
                                         detail=f"{len(times)} failures total, >= {thr} in {win}s"))
                        break
    return hits


def enrich_ip(ip, api_key=None, cache={}):
    """GeoIP via ip-api.com (free, no key) and reputation via AbuseIPDB (key optional)."""
    import requests
    if ip in cache:
        return cache[ip]
    info = {"country": "?", "abuse_score": None}
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,as", timeout=5).json()
        info["country"] = r.get("country", "?")
        info["asn"] = r.get("as", "")
        time.sleep(1.4)  # free tier: 45 req/min
    except Exception:
        pass
    if api_key:
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check",
                             headers={"Key": api_key, "Accept": "application/json"},
                             params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=5).json()
            info["abuse_score"] = r["data"]["abuseConfidenceScore"]
        except Exception:
            pass
    cache[ip] = info
    return info


def table(rows, headers):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |")
    return "\n".join(out)


def build_report(events, hits, enrich, api_key):
    sessions = {e["session"] for e in events if "session" in e}
    ips = Counter(e["src_ip"] for e in events if e.get("eventid") == "cowrie.session.connect")
    fails = [e for e in events if e.get("eventid") == "cowrie.login.failed"]
    succ = [e for e in events if e.get("eventid") == "cowrie.login.success"]
    users = Counter(e.get("username") for e in fails + succ)
    pwds = Counter(e.get("password") for e in fails + succ)
    cmds = Counter(e.get("input") for e in events if e.get("eventid") == "cowrie.command.input")
    downloads = [e for e in events if e.get("eventid") == "cowrie.session.file_download"]
    times = [e["timestamp"] for e in events if "timestamp" in e]
    period = f"{min(times)} to {max(times)}" if times else "n/a"

    md = [f"# Honeypot Findings Report\n",
          f"*Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}* | Period: {period}\n",
          "## Summary\n",
          table([("Total events", len(events)), ("Sessions", len(sessions)),
                 ("Unique source IPs", len(ips)), ("Failed logins", len(fails)),
                 ("Successful logins", len(succ)), ("Commands executed", sum(cmds.values())),
                 ("File downloads", len(downloads))], ["Metric", "Value"]), ""]

    top_ips = ips.most_common(10)
    rows = []
    for ip, n in top_ips:
        if enrich:
            i = enrich_ip(ip, api_key)
            rows.append((ip, n, i.get("country"), i.get("abuse_score", "-")))
        else:
            rows.append((ip, n))
    md += ["## Top attacking IPs\n",
           table(rows, ["IP", "Connections", "Country", "AbuseIPDB score"] if enrich else ["IP", "Connections"]), ""]
    md += ["## Top usernames\n", table(users.most_common(10), ["Username", "Attempts"]), "",
           "## Top passwords\n", table(pwds.most_common(10), ["Password", "Attempts"]), "",
           "## Top commands\n", table(cmds.most_common(10), ["Command", "Count"]), ""]

    # Detections grouped by rule
    by_rule = defaultdict(list)
    for h in hits:
        by_rule[h["rule"]["id"]].append(h)
    rows = []
    for rid, hs in sorted(by_rule.items()):
        r = hs[0]["rule"]
        rows.append((rid, r["name"], r["severity"], len(hs), f'{r["mitre"]["id"]} {r["mitre"]["name"]}'))
    md += ["## Detections & MITRE ATT&CK mapping\n",
           table(rows, ["Rule", "Name", "Severity", "Hits", "Technique"]) if rows else "_No detections._", ""]

    tactics = Counter(h["rule"]["mitre"]["tactic"] for h in hits)
    if tactics:
        md += ["## ATT&CK tactics observed\n", table(tactics.most_common(), ["Tactic", "Detections"]), ""]

    if downloads:
        md += ["## Downloaded files\n", table([(d.get("url", ""), d.get("shasum", "")) for d in downloads],
                                              ["URL", "SHA-256"]), ""]
    return "\n".join(md)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile")
    ap.add_argument("--rules", default=str(ROOT / "detection" / "rules.yml"))
    ap.add_argument("--out", default=str(ROOT / "reports" / "report.md"))
    ap.add_argument("--enrich", action="store_true", help="GeoIP + AbuseIPDB lookups (network)")
    a = ap.parse_args()

    events = load_events(a.logfile)
    if not events:
        sys.exit("No events found in log file.")
    rules = yaml.safe_load(open(a.rules))["rules"]
    hits = apply_rules(events, rules)
    report = build_report(events, hits, a.enrich, os.getenv("ABUSEIPDB_API_KEY"))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(report)
    print(report)
    print(f"\n[+] Report written to {a.out}")


if __name__ == "__main__":
    main()
