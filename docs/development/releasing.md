# Releasing

Everything is built from the GitHub repository by the **Release** workflow
(`.github/workflows/release.yml`): the bundles, the images, the checksums and the GitHub
release. Nothing is uploaded by hand.

| Job | Runner | Output |
|---|---|---|
| `bundles` | ubuntu-latest | tests, `fr0ntier-vX.Y.Z-{arm,x64}.tar.gz` (`make release`) |
| `image-x64` | ubuntu-latest | `.iso`, `.img.xz`, `.qcow2` (`image/build.sh x64`) |
| `image-rpi` | ubuntu-24.04-arm | `-arm-rpi.img.xz` (`image/build.sh rpi`) |
| `publish` | ubuntu-latest | `checksums.txt` (and `checksums.txt.sig` when signing is set up), the GitHub release (tags only) |

## Release signing (optional)

Without a key, releases are published with `checksums.txt` only and the updater and the
installer check the SHA-256. With an **Ed25519** key, `checksums.txt` is also signed and
every build made from then on **requires** the signature: a release that is not signed,
or signed with another key, is refused. This protects the firewalls even if the GitHub
account or a release file were tampered with.

The public key is committed in `packaging/keys/release-signing.pub` and built into the
binary; the private key is a GitHub Actions secret and **never** goes into the
repository (`*.key` is ignored). Once the public key is committed the secret must exist,
or the release fails.

Create it on your computer. On Windows, the OpenSSL that comes with Git works
(PowerShell, from the repository folder):

```powershell
$openssl = "C:\Program Files\Git\usr\bin\openssl.exe"
& $openssl genpkey -algorithm ed25519 -out "$HOME\fr0ntier-release.key"
& $openssl pkey -in "$HOME\fr0ntier-release.key" -pubout -out packaging\keys\release-signing.pub
Get-Content -Raw "$HOME\fr0ntier-release.key" | gh secret set FR0NTIER_SIGNING_KEY
git add packaging/keys/release-signing.pub
git commit -m "release signing key"
```

On Linux or macOS:

```bash
openssl genpkey -algorithm ed25519 -out ~/fr0ntier-release.key
openssl pkey -in ~/fr0ntier-release.key -pubout -out packaging/keys/release-signing.pub
gh secret set FR0NTIER_SIGNING_KEY < ~/fr0ntier-release.key
```

Keep `fr0ntier-release.key` in a password manager or an offline backup and delete the
loose copy. If it is lost, installed systems cannot verify new releases: they would have
to be updated once by hand with a bundle signed by the new key.

To check a local build: `FR0NTIER_SIGNING_KEY="$(cat ~/fr0ntier-release.key)" make release sign`.

## Publishing a version

1. Update `VERSION` and move the notes from `[Unreleased]` to `[X.Y.Z]` in
   `CHANGELOG.md`; run `go run ./tools/docgen`.
2. **Try the images first**: *Actions → Release → Run workflow* on `main` builds every
   file without publishing. Download the artifacts and boot them in a VM (and the
   Raspberry Pi image on a Pi).
3. Tag and push:

    ```bash
    git tag -a vX.Y.Z -m "fr0ntier vX.Y.Z"
    git push origin main vX.Y.Z
    ```

The workflow checks that `VERSION` matches the tag, builds everything, signs the
checksums (if a key is set up) and publishes the release with the notes of the CHANGELOG and the downloads
table. A tag with a `-` (`v1.1.0-beta.1`) is published as a pre-release, which only the
`beta` update channel receives. The documentation is published by the **Docs** workflow
when the docs change on `main` and on tags.

## Building the images locally

On a Debian or Ubuntu machine with docker (the root filesystem is created by
`mmdebstrap` in a `debian:trixie` container):

```bash
sudo apt-get install grub-pc-bin grub-efi-amd64-bin grub-common mtools xorriso \
  squashfs-tools qemu-utils dosfstools fdisk e2fsprogs xz-utils
make release
sudo make image-x64                 # dist/*.iso, *.img.xz, *.qcow2
sudo make image-rpi                 # on an arm64 machine
```

Test them with QEMU:

```bash
qemu-img create -f qcow2 disk.qcow2 8G
qemu-system-x86_64 -enable-kvm -m 2048 -cdrom dist/fr0ntier-vX.Y.Z-x64.iso \
  -drive file=disk.qcow2,if=virtio -nic user,model=virtio -nic user,model=virtio
```

### What is inside an image

- Debian 13 *minbase* with the packages fr0ntier needs, `linux-image-*`, firmware for
  common NICs and Wi-Fi, `unattended-upgrades`, and fr0ntier installed with
  `install.sh --image` (services enabled, nothing started, no network configuration).
- No SSH host keys, an empty `machine-id` and a locked root account: all are created at
  the first boot by `fr0ntier-firstboot.service` (`packaging/image/firstboot.sh`), which
  also grows the root filesystem, reads the optional settings file, detects the ports,
  runs the same network module as the script installer and reboots once.
- The ISO is a live system (`live-boot`) whose only job is
  `packaging/image/install-to-disk.sh`; the fr0ntier services do not start on it.
