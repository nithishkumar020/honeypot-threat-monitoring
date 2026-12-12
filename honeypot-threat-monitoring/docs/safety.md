# Safety & Legal Checklist

- [ ] Honeypot runs on a **disposable VM/VPS**, not your daily-driver Kali install, and never on your home LAN with exposure.
- [ ] No real credentials, keys, or data on the honeypot host.
- [ ] Your own admin SSH is on a different port with key-only auth.
- [ ] Outbound traffic from the honeypot is restricted (egress firewall: allow only DNS/NTP/log forwarding) so it cannot be used to attack others.
- [ ] OpenSearch/Dashboards are bound to `127.0.0.1` or behind VPN/firewall (security plugin is disabled in this lab config).
- [ ] Captured malware is **never executed**; store it in a non-executable directory, hash it, analyze only in an isolated sandbox.
- [ ] Check your cloud provider's acceptable-use policy about honeypots before deploying.
- [ ] Do not publish raw attacker IPs/logs in a way that violates privacy rules in your region; aggregate or anonymize in public reports.
- [ ] You only attack-test systems **you own**.

## Hardening notes
- Cowrie container: `cap_drop: ALL`, `no-new-privileges`, non-root user.
- Example host egress rule (on the VPS):
  ```bash
  sudo ufw default deny outgoing
  sudo ufw allow out 53
  sudo ufw allow out 123/udp
  ```
