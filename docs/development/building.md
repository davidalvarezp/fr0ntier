# Building & testing

Requirements: Go ≥ 1.24, Node ≥ 18 (only for the JS syntax check), Python + MkDocs
Material for the docs.

```bash
make help          # list targets
make build         # bin/fr0ntier for the host
make build-arm64   # bin/fr0ntier-linux-arm64 (static, CGO disabled)
make test          # unit tests (root enables the NFLOG and nft integration tests)
make lint          # go vet amd64+arm64, JS syntax, shellcheck
make dev           # dry-run daemon with a demo configuration
make docs-serve    # documentation
make release       # dist/ tarballs + checksums
```

## Dry-run development mode

`fr0ntier serve --dev` (or `--root DIR`) never executes system commands: every rendered
file is written under the sandbox root and every command is appended to
`run/fr0ntier/dryrun.log` inside it. A demo configuration (router preset, WireGuard,
objects, policies, DNAT) and the user `admin` / `Fr0ntierDemo!2026` are created.

## Releasing

1. Update `VERSION` and `CHANGELOG.md`.
2. `git tag v$(cat VERSION) && git push --tags`.
3. The *Release* workflow builds arm64/amd64 tarballs and `checksums.txt`; the
   installer downloads and verifies them automatically.
