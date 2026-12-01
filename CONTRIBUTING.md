# Contributing to Nexus

Use a focused branch from `main`, such as `feature/explorer-topology` or
`fix/backup-retention`. Keep commits small and describe the change plainly.
Run checks on the branch before opening a PR. Include the checks you ran,
any changes to permissions or persisted data, and screenshots for UI changes.

## Local setup

Install the Go version in [go.mod](nexus/go.mod), a C compiler, Node.js 22.20,
npm, Python 3, and Docker with Compose v2 for packaging tests.

```sh
make install
make check
make build
cd nexus
./nexus setup --env-file .env --owner owner --db nexus.db
NEXUS_BIND_ADDRESS=127.0.0.1 ./nexus
```

The Go service is in `nexus/`. The Vue app is in `nexus-vue/`. Integration
clients live in `integrations/` and disposable fixtures in `scripts/`.

## Browser and recovery tests

```sh
npm --prefix nexus-vue run browser:install
make browser
make recovery
```

Use `make scripts-check` to check formatting and syntax for fixture scripts.
Use disposable accounts and infrastructure for integrations. Keep production
credentials, data, logs, and private notes out of test artifacts and PRs.

See [support](SUPPORT.md) for ordinary issues and [security](SECURITY.md) for
private vulnerability reports.

## Capture the demo

Build a local Nexus Docker image from tracked source. Install the fixture
dependencies with `make install`, Playwright Chromium as above, and FFmpeg.
Then run:

```sh
make scripts-check
source_dir="$(mktemp -d)/source"
python3 scripts/ci/export_source.py "$source_dir" --ref HEAD
docker build -t nexus:local "$source_dir"
docs/validation/ci-tools/bin/python scripts/demo_capture.py nexus:local /tmp/nexus-demo-media
```

The script creates a disposable demo container and serves browser traffic through
a loopback fixture. It generates a new account and deletes the container and its
data after capture.

The media fixture uses fictional infrastructure, isolated SSH targets and a restricted loopback proxy. It captures real dashboard, Explorer, search, reports, tool settings and backup preparation screens. Its full tour and shorter highlight GIF are recordings of the application. It does not expose a public terminal or connect to personal infrastructure.
