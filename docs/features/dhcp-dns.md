# DHCP & DNS

## DHCP server

**Network → DHCP Server** configures one pool per interface (dnsmasq in DHCP-only mode):
range, lease time, gateway, DNS and NTP servers (default: the interface address),
domain, extra options (dnsmasq syntax) and IPv6 router advertisements (SLAAC + RDNSS).

- **Reservations** pin a MAC address to an IP and a hostname.
- **Active leases** shows current clients with a *Reserve* button.
- Hostnames are registered in the local DNS zone automatically.

## Vixia DNS server

The DNS server is part of the Vixia binary and runs as the unprivileged `vixia-dns`
user. It listens on port 53 for clients on interfaces with **DNS** administrative
access (plus an internal ACL with the same networks).

### Resolution pipeline

```mermaid
flowchart LR
  Q[query] --> ACL{ACL / rate limit}
  ACL --> L{local zone?}
  L -- yes --> A1[answer]
  L -- no --> F{blocked?}
  F -- yes --> B[0.0.0.0 / NXDOMAIN]
  F -- no --> C{cache?}
  C -- hit --> A2[answer]
  C -- miss --> U[conditional forwarder or upstreams]
  U --> CN{CNAME cloaking / rebind?}
  CN -- block --> B
  CN -- ok --> A3[answer + cache]
```

### Local DNS

- `hostname.domain` and `vixia.domain` resolve to the firewall LAN addresses.
- DHCP clients and reservations are published as `name.domain` (+ reverse PTR).
- **Local records**: A, AAAA, CNAME, TXT, MX, PTR, SRV; short names get the local domain
  appended; wildcards such as `*.apps.lan` are supported.
- Names under the local domain that do not exist return NXDOMAIN and are never sent to
  the Internet; private reverse zones are answered locally as well.
- **Conditional forwarders** send a domain (e.g. `corp.example.com`) to internal servers.
