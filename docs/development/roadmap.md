# Roadmap

Done in 1.0: remote users and groups, two-factor authentication (authenticator / e-mail),
identity-based policies, reverse proxy with Let's Encrypt.

Ideas for the next releases (contributions welcome):

- [ ] Policy-based routing (route by source/policy) and per-WAN load balancing
- [ ] DHCP relay and DHCPv6 stateful pools
- [ ] IPsec road warriors (IKEv2 EAP / certificates)
- [ ] LDAP / RADIUS for administrators and remote users
- [ ] Push notifications for VPN logins (authenticator push)
- [ ] Captive portal for guest networks
- [ ] High availability (keepalived + conntrackd)
- [ ] Dynamic routing with FRR (OSPF/BGP)
- [ ] Optional IDS/IPS module (Suricata) for boards with enough CPU
- [ ] ACME certificates for the web UI (the reverse proxy already has them)
- [ ] DNS-01 validation for wildcard certificates
- [ ] Scheduled configuration backups to remote storage
- [ ] Per-host bandwidth history and quotas
- [ ] Translations of the web UI
