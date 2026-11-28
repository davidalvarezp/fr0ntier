# Contributing to fr0ntier

Thanks for your interest! fr0ntier aims to stay **light, auditable and dependency-free**.

## Ground rules

- Go code uses the **standard library only** (no third-party modules) and builds with `CGO_ENABLED=0`.
- System integration uses packages available in Debian 13 (nftables, systemd-networkd, dnsmasq, nginx, dehydrated, WireGuard, OpenVPN, strongSwan, hostapd, chrony…).
- The web UI is plain ES modules, HTML and CSS embedded in the binary — no build step, no npm runtime dependencies.
- Every configuration change must go through the candidate → validate → commit path. Never touch system files outside a renderer.
- New features need validation rules, renderer tests and documentation.

## Workflow

1. Fork and create a branch: `git checkout -b feature/my-change`.
2. Develop with the dry-run daemon: `make dev` (renders everything under `./.fr0ntier-dev`).
3. Run `make lint test` (requires Go ≥ 1.24 and Node ≥ 18 for the JS syntax check).
4. If you touched networking or the firewall, test on real hardware and describe it in the PR.
5. Update `CHANGELOG.md` and `docs/` (`make docs-ref` regenerates the reference pages).
6. Open a pull request.

## Commit messages

Use short imperative subjects (`dns: add SRV records`, `ui: fix policy drag and drop`).

## Code layout

See [docs/development/layout.md](docs/development/layout.md).

## License

By contributing you agree that your contributions are licensed under the
GNU Affero General Public License v3.0 together with the additional terms in
[NOTICE](NOTICE) (author attribution "fr0ntier | By dap", marking of modified
versions and no trademark rights). Pull requests that remove or weaken the
attribution will not be accepted.
