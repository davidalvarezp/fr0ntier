# Updates & uninstall

fr0ntier updates itself from the [GitHub releases](https://github.com/davidalvarezp/fr0ntier/releases)
of the project, the same way on an image and on a script installation. Debian (kernel,
OpenSSL, nginx…) keeps its own security updates.

## Update fr0ntier

### From the web interface

**System → Updates** shows the installed version, the latest release of your channel
and its release notes. A badge appears in the top bar when an update is available.

1. **Check now** looks for a new release (fr0ntier also checks once a day when
   *Check automatically* is on; nothing is downloaded or installed on its own).
2. **Download** fetches the bundle of your edition and verifies it.
3. **Install** (super administrator) installs it. The web interface reconnects by itself
   when the new version is up (one or two minutes).

Download a backup first (**System → Backup & Restore**): it is good practice even though
the updater keeps its own rollback copy.

### From the console or SSH

```bash
sudo fr0ntier update            # installed / available version and state
sudo fr0ntier update check
sudo fr0ntier update download
sudo fr0ntier update install    # asks for confirmation
sudo fr0ntier update rollback   # back to the version before the last update
```

The same is available in the CLI (`get system update`, `execute update check |
download | install`), in the rescue menu (`fr0ntier console` → **u) Updates**) and in
the [REST API](../reference/api.md) (`/api/v1/system/update`).

### Channels

| Channel | Receives |
|---|---|
| `stable` *(default)* | final releases (`v1.0.2`) |
| `beta` | final releases and pre-releases (`v1.1.0-beta.1`) |

Change it in **System → Updates → Update settings** or in the CLI:

```
config system update-settings
set channel beta
end
execute commit
```

### How updates are verified

Each release publishes `checksums.txt`, the SHA-256 of every file. Before anything is
installed, the updater:

1. downloads only over HTTPS from GitHub, with size limits;
2. if the build carries a release key (`packaging/keys/release-signing.pub`), verifies
   the **Ed25519 signature** of `checksums.txt` (`checksums.txt.sig`): a release signed
   with another key, or not signed, is refused;
3. checks the SHA-256 of the bundle against `checksums.txt`;
4. extracts it safely (no absolute paths, `..`, links or files outside the bundle).

Release signing is optional (see [Releasing](../development/releasing.md)); without it,
step 2 is skipped and the Updates page says so.

The script installer applies the same checks when it downloads a release.

### What happens during an installation

The installation runs in its own systemd unit (`fr0ntier-update`), so it is not
interrupted when the daemon restarts:

1. a **rollback copy** is saved in `/var/lib/fr0ntier/update/rollback/`: the current
   binary, its installer and the whole `/etc/fr0ntier` directory;
2. the installer of the new version runs (`install.sh --upgrade`): it keeps the
   configuration, versions, metrics and logs, and upgrades the configuration format if
   needed;
3. fr0ntier must come back **healthy** within three minutes and report the new
   version;
4. if any step fails, the rollback copy is restored automatically (configuration,
   binary and services) and the result is shown in **System → Updates → Last
   installation**. The log is kept in `/var/lib/fr0ntier/update/install-<version>.log`.

An installation never reboots the machine. If a Debian update needs a reboot (a new
kernel), the Updates page says so.

### Debian security updates

`unattended-upgrades` installs the **Debian security updates** automatically every day
(only the `trixie-security` archive, never a reboot). Check its log in
`/var/log/unattended-upgrades/`. To upgrade Debian completely:

```bash
sudo apt-get update && sudo apt-get full-upgrade
```

### Manual upgrade with the script

Script installations can still be upgraded from the repository:

```bash
cd ~/fr0ntier            # the directory you cloned
git pull
sudo ./install.sh --upgrade
```

## Coming from the 0.1 beta (Vixia)

The project was renamed for 1.0 and every path changed (`/etc/vixia` → `/etc/fr0ntier`,
`vixia.service` → `fr0ntier.service`…), so a beta installation is not upgraded in place:

1. On the beta, export the running configuration: **System → Backup & Restore → Export
   running config (JSON)**.
2. Uninstall the beta (`sudo ./uninstall.sh` in the old `vixia` directory) and reboot.
3. Install fr0ntier ([Installation](installation.md)).
4. **System → Backup & Restore → Load into candidate** with the exported JSON, review the
   diff and commit. Administrators are not part of the configuration: create them again.

## Uninstall

```bash
cd /usr/share/fr0ntier/installer     # or the directory you cloned
sudo ./uninstall.sh                  # keep /etc/fr0ntier and /var/lib/fr0ntier
sudo ./uninstall.sh --purge          # remove everything
sudo systemctl reboot
```

The uninstaller removes units, firewall tables and rendered files, restores the files
saved at install time (`/etc/network/interfaces`, resolver…) and re-enables the
services that were enabled before (networking, NetworkManager, systemd-resolved…). On a
machine installed from an image, reinstall it instead.
