# Honeypot & Threat Monitoring System

A small SOC-style lab: a **Cowrie SSH/Telnet honeypot** feeds a **Fluent Bit → OpenSearch → Dashboards** pipeline,
with **custom detection rules mapped to MITRE ATT&CK**, **IP enrichment** (GeoIP + AbuseIPDB) and an automated
**findings report**. Built and run from Kali Linux with Docker.

> **Status:** 🚧 in progress. Update this section as you finish phases.

## Architecture

```
 Internet / lab attacker
        │ :2222 (SSH) :2223 (Telnet)
        ▼
 ┌───────────────┐   cowrie.json   ┌──────────┐      ┌────────────┐     ┌────────────────────┐
 │ Cowrie (Docker)├───────────────►│ Fluent Bit ├─────►│ OpenSearch ├────►│ OpenSearch Dashboards│
 └───────────────┘   (shared vol)  └──────────┘      └────────────┘     └────────────────────┘
        │
        └──► scripts/analyze.py ──► detection/rules.yml (MITRE ATT&CK) ──► reports/report.md
                    └── GeoIP + AbuseIPDB enrichment
```

Honeypot and monitoring stack run on **separate Docker networks**. See [docs/architecture.md](docs/architecture.md).

## Features
- Cowrie medium-interaction honeypot (SSH + Telnet), non-root, capabilities dropped
- Log pipeline into OpenSearch with daily indices (`cowrie-YYYY.MM.DD`)
- 8 detection rules (brute force, valid accounts, tool transfer, crypto-mining, discovery, persistence, defense evasion) in `detection/rules.yml`
- Every rule tagged with a MITRE ATT&CK technique and tactic
- Report generator: top IPs / usernames / passwords / commands, detections, tactics observed
- Synthetic data generator so you can test without real attacks

## Quick start (Kali Linux)

```bash
git clone https://github.com/nithishkumar020/honeypot-threat-monitoring.git
cd honeypot-threat-monitoring
./scripts/setup_kali.sh          # installs Docker, venv, sysctl; then log out/in
docker compose up -d
```

- Dashboards: http://127.0.0.1:5601  (create index pattern `cowrie-*`, time field `@timestamp`)
- Test the honeypot from another machine/VM: `ssh root@<kali-ip> -p 2222` (any password works after a few tries)
- Check logs: `tail -f data/logs/cowrie.json`

### Try the analyzer without real data
```bash
source venv/bin/activate
python scripts/make_sample_data.py
python scripts/analyze.py data/sample/cowrie_sample.json
```

### Analyze real data with enrichment
```bash
cp .env.example .env              # add your AbuseIPDB key (free tier is fine)
export $(grep -v '^#' .env | xargs)
python scripts/analyze.py data/logs/cowrie.json --enrich
```

## Project layout
```
├── docker-compose.yml        Cowrie + OpenSearch + Dashboards + Fluent Bit
├── configs/fluent-bit.conf      Log shipping config
├── detection/rules.yml       Detection rules + MITRE ATT&CK mapping
├── scripts/
│   ├── setup_kali.sh         Kali prep (Docker, sysctl, venv)
│   ├── analyze.py            Rules engine + enrichment + report generator
│   └── make_sample_data.py   Synthetic Cowrie logs for testing
├── docs/                     Architecture, safety, findings template
├── data/                     logs (git-ignored) and sample data
└── reports/                  Generated reports (git-ignored)
```

## ⚠️ Safety
Read [docs/safety.md](docs/safety.md) **before** exposing anything to the internet. Short version: never run this on
your home network or a machine holding real data; use a throwaway cloud VPS for internet exposure; restrict outbound traffic.

## Roadmap
- [x] Cowrie + OpenSearch pipeline
- [x] Rule engine with MITRE mapping
- [x] Report generator
- [ ] Deploy on isolated cloud VPS and collect 2-4 weeks of data
- [ ] OpenSearch dashboard export (`dashboards/cowrie.ndjson`) committed to repo
- [ ] Dionaea for malware capture + VirusTotal hash lookups
- [ ] Alerting (email/Telegram webhook) on high-severity detections
- [ ] Publish findings in [docs/findings.md](docs/findings-template.md)

## Results
_Fill in after data collection: attack counts, top countries, notable payloads, ATT&CK coverage._

## License
MIT
