# Remote access VPN

## WireGuard (recommended)

1. **VPN → WireGuard → Create tunnel**: name `wg0`, *Generate* the key, listen port
   51820, address `10.66.0.1/24`, administrative access `ping dns`, **public host** =
   your public DNS name or IP.
2. In *Peers* click **Add road warrior** for each device.
3. Save, add `wg0` to a zone (e.g. `VPN`) and create policies `VPN → LAN` (and
   `VPN → WAN` with NAT if clients should browse through the firewall).
4. Commit, then click the **QR** icon of a peer: scan it with the WireGuard app or
   download the `.conf`.

If the firewall is behind another router, forward UDP 51820 to it.

## OpenVPN

1. **VPN → OpenVPN → Create instance**: mode server, UDP 1194, network `10.8.0.0/24`,
   push routes (your LANs), push DNS, public host.
2. Add clients in the *Clients* table, save and commit — certificates are issued.
3. Download each client profile (`.ovpn`) from the client row.
4. Add `ovpn1` to a zone and write policies.

Disabling or removing a client revokes its certificate (CRL) at the next commit.
