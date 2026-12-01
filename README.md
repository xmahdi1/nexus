<p align="center">
  <img src="nexus-vue/public/logo.svg" width="160" height="160" alt="Nexus">
</p>
<h1 align="center">Your servers. One workspace.</h1>
<p align="center">Inspect Linux infrastructure, manage containers, and keep operations and recovery in view.</p>
<p align="center">
  <a href="https://github.com/xmahdi1/nexus/actions/workflows/ci.yml"><img src="https://github.com/xmahdi1/nexus/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/xmahdi1/nexus/releases"><img src="https://img.shields.io/github/v/release/xmahdi1/nexus?include_prereleases" alt="Latest release, including prereleases"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
</p>
<p align="center">
  <a href="#install">Install</a> · <a href="DEPLOYMENT.md">Deployment guide</a> · <a href="ARCHITECTURE.md">Architecture</a> · <a href="SECURITY.md">Security</a> · <a href="ROADMAP.md">Roadmap</a>
</p>

![Nexus dashboard with three online fictional servers](.github/media/dashboard.png)

Nexus brings your Linux servers into one workspace. Connect over SSH to check on your hosts, manage containers and get things done.

## Take a look

![Nexus exploring servers, topology and search](.github/media/quick-tour.gif)

[Full tour](.github/media/navigation.gif) · Recorded with fictional servers in an isolated demo.

## Find your way around

See your servers, containers, networks and services in Explorer. Search across hosts, label resources and turn discoveries into reports with your own notes.

![Infrastructure Explorer in Nexus](.github/media/explorer.png)

## Get to work

- **Servers:** SSH terminals, files, metrics and logs.
- **Applications:** Docker, Compose, app templates and YAML editing.
- **Networking:** supported nginx/Caddy routes, certificates and firewall tools.
- **Optional tools:** Ansible, GitHub, Vault and guided backups. Turn them on in Settings.

![A resource report with an operator runbook](.github/media/report.png)

## Install

The latest release is **`0.1.0-rc.1`** for Linux AMD64 and ARM64. Some features shown above are newer and await the next release.

### Guided installation

You'll need Docker Engine, Compose v2, Python 3 and [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/).

Download and check the versioned installer:

```sh
mkdir nexus-install-tools
cd nexus-install-tools
release=https://github.com/xmahdi1/nexus/releases/download/v0.1.0-rc.1
curl --fail --location --proto '=https' --tlsv1.2 "$release/deploy.py" -o deploy.py
curl --fail --location --proto '=https' --tlsv1.2 "$release/SHA256SUMS" -o SHA256SUMS
grep '  deploy.py$' SHA256SUMS | sha256sum --check
python3 deploy.py --release 0.1.0-rc.1
```

The installer verifies the signed image and prepares local storage. Follow the [HTTPS](DEPLOYMENT.md#secure-access) and [first sign-in](DEPLOYMENT.md#first-sign-in) steps to finish setup.

### Docker Compose

Follow the [Compose guide](DEPLOYMENT.md#manual-docker-compose) to verify the image and create `.env` before starting:

```yaml
services:
  nexus:
    image: ghcr.io/xmahdi1/nexus:0.1.0-rc.1
    restart: unless-stopped
    ports:
      - "127.0.0.1:8090:8080"
    env_file: .env
    volumes:
      - nexus-data:/data
      - ./.env:/app/.env
volumes:
  nexus-data:
```

The guide covers credentials, storage permissions and HTTPS.

### Build from source

To try unreleased changes:

```sh
git clone https://github.com/xmahdi1/nexus.git
cd nexus
python3 scripts/deploy.py --build
```

[Development setup and tests →](CONTRIBUTING.md)

## How it fits together

Run Nexus on a Linux Docker host with persistent storage and HTTPS. It reaches your servers over SSH; integrations need their own tools and permissions.

```mermaid
flowchart LR
  Browser -->|HTTPS| Proxy[Reverse proxy]
  Proxy --> Nexus[Go API + Vue UI]
  Nexus --> DB[(SQLite)]
  Nexus -->|SSH| Servers[Linux servers]
  Nexus --> Integrations[GitHub · Vault]
```

## Keep it safe

Nexus supports encrypted credentials, scoped roles, revocable sessions, MFA and audit logs. Protect it like any other admin tool. Keep its listener private, don't mount the host Docker socket, and back up the database **with its encryption key**.

Read [security guidance](SECURITY.md) and [recovery instructions](DEPLOYMENT.md#recover-or-roll-back). Automated checks run in CI; an independent human security audit is still pending.

## Get involved

[Deployment](DEPLOYMENT.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Support](SUPPORT.md) · [Report a vulnerability](SECURITY.md)

Nexus is open source under the [MIT License](LICENSE).
