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

Nexus is a self-hosted dashboard for people who look after Linux servers. Connect hosts over SSH, see what is running, and move from inspection to the tools you need: terminals, containers, files, automation and backups.

It runs on infrastructure you control, with no Nexus cloud account or mandatory cloud service. Start with one server; enable optional tools in Settings when you need them.

## See it in use

![A real Nexus session exploring online servers, topology and search](.github/media/quick-tour.gif)

[Watch the full workflow tour](.github/media/navigation.gif), including report editing and history, tool settings and backup policy preparation. These recordings use the running application and isolated SSH fixtures with fictional infrastructure. No production systems or credentials appear.

## Know what is running

Discover registered hosts, storage, interfaces, listeners, systemd services, Docker objects and supported nginx/Caddy routes. Browse the infrastructure in Explorer, save views, add shared labels, and search observed facts. Reports keep generated observations separate from your own runbooks.

![Infrastructure Explorer in Nexus](.github/media/explorer.png)

Relationships represent recorded evidence. Stale observations and incomplete coverage remain visible; a topology view is not proof of physical cabling, reachability or a safe change.

## Work where the systems run

Open SSH terminals and SFTP files, inspect live metrics and logs, manage container lifecycles and saved Compose deployments, edit YAML, and work with supported proxy, certificate and firewall tools. Marketplace templates are available for supported applications.

Ansible projects, GitHub workflows and runners, Vault tools, guided backups and supervised operations are available as opt-in modules. Enabling a tool does not install software, grant permissions or launch jobs. Each integration has its own prerequisites and access rules.

![A generated resource report with an operator runbook](.github/media/report.png)

## Install

**Nexus is prerelease software.** The published container is `0.1.0-rc.1`, for Linux AMD64 and ARM64. `main` includes newer features and the improved first-run guide; those changes are not in that image yet. There is no published stable `0.1.0` image.

### Guided installation

Use a Linux host with Docker Engine, Compose v2, Python 3 and [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/). No Go compiler, Node.js or source checkout is needed.

Download the installer from the exact release, check its checksum, then run it:

```sh
mkdir nexus-install-tools
cd nexus-install-tools
release=https://github.com/xmahdi1/nexus/releases/download/v0.1.0-rc.1
curl --fail --location --proto '=https' --tlsv1.2 "$release/deploy.py" -o deploy.py
curl --fail --location --proto '=https' --tlsv1.2 "$release/SHA256SUMS" -o SHA256SUMS
grep '  deploy.py$' SHA256SUMS | sha256sum --check
python3 deploy.py --release 0.1.0-rc.1
```

Review downloaded scripts before running them. The checksum checks the download against the release; the installer separately verifies the container's signing identity and pins its digest. It prepares private storage and configuration and starts a loopback listener. It does not install Docker or configure your firewall, DNS or HTTPS proxy.

Configure [secure HTTPS access](DEPLOYMENT.md#secure-access) before signing in. The existing rc.1 uses legacy administrator setup; follow its [first-login instructions](DEPLOYMENT.md#first-sign-in). The next-release installer creates a named administrator before startup and opens a guided setup after sign-in.

### Docker Compose

Prefer managing Compose yourself? Follow the [complete manual installation](DEPLOYMENT.md#manual-docker-compose) to verify the image, generate credentials using the container, set private file ownership and start this service:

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

The guide pins the verified image digest and explains persistent storage and HTTPS. Keep the database and matching encryption key together in private recovery storage.

### Build from source

For contributors and anyone testing unreleased changes:

```sh
git clone https://github.com/xmahdi1/nexus.git
cd nexus
python3 scripts/deploy.py --build
```

See [native development and checks](CONTRIBUTING.md). Source builds need network access and more resources than running the prebuilt image.

## Requirements and boundaries

- A Linux Docker host with persistent storage; the supported release has native AMD64 and ARM64 images.
- A trusted HTTPS entry point. Keep direct access to the management listener private.
- SSH access from the controller to each registered Linux host, using a dedicated account and appropriate tool permissions.
- Separate prerequisites for integrations, such as Docker on a container host or Ansible on a selected controller.

Nexus stores local application state in SQLite. One Go service serves the Vue UI and API; most infrastructure operations execute on the registered host over SSH.

```mermaid
flowchart LR
  Browser[Browser] -->|HTTPS| Proxy[Trusted reverse proxy]
  Proxy --> Controller[Go API + Vue UI]
  Controller --> State[(SQLite + encrypted credentials)]
  Controller -->|SSH| Hosts[Registered Linux hosts]
  Hosts --> Tools[Containers · system tools · Ansible]
  Controller --> Providers[Configured GitHub and Vault integrations]
```

## Security and recovery

Credentials are encrypted with the installation's data key. Access uses explicit roles and host/group scope, revocable sessions, optional MFA and audit records. A controller able to operate infrastructure is a trusted administrative system: protect its host, configuration, backups and network access.

Do not mount the controller host's Docker socket into Nexus. Review requested privileges before running automation, deploying templates or changing a host. Back up remote application data separately from the Nexus database. Read [security boundaries](SECURITY.md) and rehearse [recovery and rollback](DEPLOYMENT.md#recover-or-roll-back).

The project has automated security checks and regression tests. It has not undergone an independent human security audit.

## Documentation and project status

The deployment guide in this repository is public. A broader VitePress user guide is being prepared; a public website address will be added once it is deployed and verified. Private documentation source links are deliberately absent here.

The [roadmap](ROADMAP.md) distinguishes delivered work from planned platform features. Kubernetes manifest suggestions are available in the YAML editor; managed Kubernetes, commercial cloud services and the proposed IaC work remain planned.

## Contribute

Bug reports, reproducible installation feedback, documentation fixes and code contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for build/test commands and the contribution process, [SUPPORT.md](SUPPORT.md) for help, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

Nexus is released under the [MIT License](LICENSE).
