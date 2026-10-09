# Upgrade & uninstall

## Upgrade

```bash
cd ~/vixia            # the directory you cloned
git pull
sudo ./install.sh --upgrade
```

The configuration, versions, metrics and logs are kept. The previous binary is saved
as `/var/lib/vixia/backups/vixia.previous`. Before upgrading, download a backup from
**System → Backup & Restore**.

## Roll back a bad upgrade

```bash
sudo install -m 0755 /var/lib/vixia/backups/vixia.previous /usr/local/bin/vixia
sudo systemctl restart vixia vixia-dns
```

## Uninstall

```bash
sudo ./uninstall.sh          # keep /etc/vixia and /var/lib/vixia
sudo ./uninstall.sh --purge  # remove everything
sudo systemctl reboot
```

The uninstaller removes units, firewall tables and rendered files, restores the files
saved at install time (`/etc/network/interfaces`, resolver…) and re-enables the
services that were enabled before (networking, NetworkManager, systemd-resolved…).
