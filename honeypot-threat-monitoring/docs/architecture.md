# Architecture

## Components
| Component | Role | Network |
|---|---|---|
| Cowrie | Medium-interaction SSH/Telnet honeypot, records sessions, credentials, commands, downloads | `honeynet` |
| Fluent Bit | Tails `cowrie.json` from a read-only mount and ships to OpenSearch | `monitornet` |
| OpenSearch | Stores/indexes events | `monitornet`, bound to 127.0.0.1 |
| Dashboards | Visualization (top IPs, creds, commands, timeline) | `monitornet`, bound to 127.0.0.1 |
| analyze.py | Applies `detection/rules.yml`, enriches IPs, writes report | host |

## Data flow
1. Attacker connects to the honeypot port.
2. Cowrie writes JSON events (`cowrie.session.connect`, `cowrie.login.failed/success`, `cowrie.command.input`, `cowrie.session.file_download`).
3. Fluent Bit ships to index `cowrie-YYYY.MM.DD`.
4. Dashboards visualize; `analyze.py` produces detections + report.

## Deployment modes
- **Lab mode (Kali VM, host-only/internal network):** attack it yourself with `hydra`, `nmap`, `ssh`. Safe for development.
- **Internet mode (recommended: separate cloud VPS):** run Cowrie on the VPS with a public IP, forward logs to your
  Kali machine over WireGuard/SSH tunnel, or run the whole stack on the VPS. Do not port-forward your home router to Kali.

## Detection rule format
See `detection/rules.yml`. Types: `match` (single event), `command_regex` (commands), `threshold` (N events per window per key).
