# Deploy Nexus

## Choose an installation method

The published image is **0.1.0-rc.1**, a prerelease with native Linux AMD64 and ARM64 builds. Newer features on `main`, including named-owner setup and the browser getting-started guide, require a future release or an explicit source build. Do not substitute an unpublished stable version in commands.

- **Guided installer:** use the versioned release asset with `--release 0.1.0-rc.1`.
- **Manual Docker Compose:** verify the same image, create credentials with its embedded binary, and manage your configuration yourself.
- **Source:** use `scripts/deploy.py --build` or the native developer workflow.

Neither container method requires Go or Node.js on the installation host.

## Requirements

Use a Linux host with a local Docker Engine, Compose v2, Python 3 and persistent storage. The signed-release installer also needs Cosign. Use an ordinary local account with Docker access; Docker access itself is administrative authority over that host. The installer uses local bind mounts and refuses remote Docker endpoints.

Keep capacity for the image, database and recovery copies. A small installation can start with a 1 GiB controller budget, but this is planning guidance, not a tested performance minimum; allow more for builds, backup work and a growing fleet. Monitor actual usage. Runtime images are non-root and need no Docker socket, privileged mode or host filesystem mount.

Managed hosts must be reachable over SSH from the controller. SFTP is required for file editing. Host tools such as Docker, nginx, Caddy, Ansible and UFW require their own supported software and OS permissions. Grant only the permissions needed by the tools you use.

## Guided install and migration

Download `deploy.py` and `SHA256SUMS` from the exact [release](https://github.com/xmahdi1/nexus/releases/tag/v0.1.0-rc.1), check the installer checksum as shown in [README](README.md#guided-installation), review it, then run:

```sh
python3 deploy.py --release 0.1.0-rc.1 --directory "$HOME/nexus"
```

Choose **new**, an empty installation directory and a loopback port. The installer verifies the release workflow's Cosign identity, resolves the immutable digest, prepares private credentials/storage and checks readiness. It does not configure DNS, firewall rules or a TLS proxy.

The current development installer defaults to the published prerelease. Use `--build` explicitly for a source build. `--image` is for an already trusted local test image and does not verify a registry signature. Do not use it to bypass release verification for normal installs.

For **migrate**, prepare the existing matching `.env`, database location and old container name or native executable. For containers, provide the database path inside the old container. For native installations, stop the process and provide its database and executable. Choose a new directory and an available port.

The installer copies a consistent database, preserves the key, migrates the copy and retains rollback material under `recovery/`. Existing saved tool choices are preserved. Keep the old controller stopped throughout cutover; never let both copies operate on the same infrastructure.

## Manual Docker Compose

These commands install the existing rc.1 image. Run them as a non-root Linux user in a new directory. The UID/GID is recorded for later Compose invocations so private files remain readable by the container without making them world-readable.

First verify the published immutable image with Cosign, then pull it:

```sh
image=ghcr.io/xmahdi1/nexus@sha256:0b2d32117c6f317f29b41341834614eef9bd5525fa2df2bfca2b545219157806
cosign verify \
  --certificate-identity https://github.com/xmahdi1/nexus/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$image"
docker pull "$image"
mkdir -m 0700 nexus
cd nexus
mkdir -m 0700 data
```

Generate credentials using the verified container. The password prompt is private; the key and hash go directly into a new mode-0600 file:

```sh
docker run --rm -it --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD,target=/setup" \
  "$image" setup --env-file /setup/.env
printf '\nNEXUS_UID=%s\nNEXUS_GID=%s\nNEXUS_TRUST_PROXY=true\n' "$(id -u)" "$(id -g)" >> .env
```

Create `compose.yaml` with the exact verified image digest:

```yaml
services:
  nexus:
    image: ghcr.io/xmahdi1/nexus@sha256:0b2d32117c6f317f29b41341834614eef9bd5525fa2df2bfca2b545219157806
    user: "${NEXUS_UID}:${NEXUS_GID}"
    restart: unless-stopped
    ports:
      - "127.0.0.1:8090:8080"
    env_file: .env
    environment:
      NEXUS_DB_PATH: /data/nexus.db
      NEXUS_PORT: "8080"
    volumes:
      - ./data:/data
      - ./.env:/app/.env
```

Activate your named owner locally **before** starting the existing rc.1 service:

```sh
docker compose config --quiet
docker compose run --rm --no-deps nexus owner-bootstrap --from-env owner
docker compose run --rm --no-deps nexus owner-activate owner
docker compose up -d
docker compose ps
docker compose logs --tail 100 nexus
```

The image handles migrations during these offline commands. No listener or background workers start. Use the named username `owner` and your chosen password at sign-in. Keep the existing legacy cutover procedure below for installations already in use.

Release candidates built after this milestone also attach `compose.yaml`, `env.example` and `installation.json` with checksums. Those assets are not present in rc.1. Their templates live in [deploy/compose.yaml](deploy/compose.yaml) and [.env.example](.env.example). Do not start the source template with its unresolved image placeholder.

## Secure access

The service is published on `127.0.0.1:8090`, so only a local proxy should reach it. Configure a trusted HTTPS reverse proxy and keep the backend off public and untrusted networks. With `NEXUS_TRUST_PROXY=true`, that proxy must replace client-supplied forwarded scheme/IP headers and preserve Host and WebSocket upgrades. Do not attach unrelated workloads to a network that can bypass the proxy.

For Caddy v2 on the same host, with a domain resolving to that host and the required ACME ports reachable:

```text
nexus.example.com {
    reverse_proxy 127.0.0.1:8090 {
        header_up X-Real-IP {remote_host}
    }
}
```

The explicit `X-Real-IP` replacement prevents a client-supplied value from becoming the address used for rate limiting. Caddy supplies forwarded scheme/IP headers; review the complete trust chain if another proxy sits in front.

For nginx, place a TLS certificate on the host using your existing certificate process. In its `http` context:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    '' close;
}
server {
    listen 443 ssl;
    server_name nexus.example.com;
    ssl_certificate /etc/letsencrypt/live/nexus.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/nexus.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 3600s;
    }
}
```

Validate with `nginx -t` or `caddy validate --config /etc/caddy/Caddyfile` before reloading your own proxy. These examples assume the proxy runs on the host; a separate proxy container needs an explicitly private network and the appropriate service upstream instead of its own loopback.

For private networking, use an already configured VPN/private route to the HTTPS proxy. Caddy `tls internal` is an option for a private hostname when you securely distribute and trust its CA on client devices. Do not disable certificate verification or expose cleartext management endpoints to work around access errors. Nexus does not yet provision an overlay VPN for its own dashboard.

A direct browser visit to the Docker loopback-published cleartext port can return `https_required`: the bridge peer inside the container is not loopback. `/health/ready` is a local readiness endpoint, not evidence that login through HTTPS works.

## First sign-in

For the manual rc.1 procedure above, sign in as `owner`. The rc.1 guided installer creates a legacy configured administrator: leave Username empty at first sign-in, then use the owner activation procedure below before inviting users.

Fresh builds with `setupOwner: true` in `nexus version` support a single local initialization:

```sh
nexus setup --env-file .env --owner owner --db nexus.db
```

Both files must be new. It creates the account and explicit administrator grants using existing identity services, before startup. It starts no listener and cannot overwrite an existing installation. There is no public administrator registration endpoint or temporary token in a URL.

After signing in to a new empty installation, the browser guide walks through the account, MFA/recovery, Settings tool choices and connecting your first server. Reopen it from Settings → Getting started. Enable MFA and store recovery codes separately from the data key.

To connect a host, open Servers → Add Server. Use a dedicated SSH account/key, check the host key through a trusted channel and test the connection. The controller's `localhost` means its container, not your managed host. Tools need both server permissions and their own prerequisites.

## First owner and additional accounts

For an existing legacy installation, take a rollback copy, stop the service and use its current image, environment and data:

```sh
docker compose stop nexus
docker compose run --rm --no-deps nexus owner-bootstrap --from-env owner
docker compose run --rm --no-deps nexus owner-activate owner
docker compose up -d
```

Activation carries over current configured credentials, MFA and explicit compatibility grants and revokes legacy sessions. Bootstrap alone does not enable named login. Additional users join by invitation. Never use fresh `setup` on an existing database or generate a replacement data key to solve a sign-in problem.

## Configuration

[.env.example](.env.example) lists application settings. The encryption key and legacy hash are required. The container defaults to `/data/nexus.db` and port 8080; the native defaults are `nexus.db` and port 8080. `NEXUS_BIND_ADDRESS` accepts an IP for a native listener; leave it unset inside the container. `NEXUS_STATIC_DIR` overrides embedded UI assets for development.

`NEXUS_SESSION_IDLE_TTL` defaults to `12h`, absolute TTL to `168h`; each accepts `1m`–`720h`, with idle no greater than absolute. `NEXUS_TRUST_PROXY` defaults false. `NEXUS_ACME_DIRECTORY_URL` selects an HTTPS Certbot CA; `NEXUS_ACME_CA_FILE` is a managed-host CA path and requires an explicit directory. `NEXUS_BACKUP_WORK_ROOT` is a private local backup work directory, default beside the database. Legacy TOTP variables are for existing configured administrators; named-account MFA is managed in Settings.

The manual Compose example uses `NEXUS_UID`/`NEXUS_GID` only for container ownership. They are Compose substitutions, not feature flags. Optional tools are controlled only in Settings → Tools. Availability, personal visibility, roles and host tool prerequisites are separate concerns.

## Recover or roll back

Before upgrading, keep a consistent stopped database snapshot, matching configuration/key, Compose file and exact old image or native executable. For the bind-mounted manual installation above:

```sh
docker compose stop nexus
install -d -m 0700 ../nexus-recovery
cp -p .env compose.yaml ../nexus-recovery/
cp -a data ../nexus-recovery/data
docker image inspect --format '{{.Id}}' "$(docker compose images -q nexus)"
docker compose up -d
```

Check that every copy succeeded. Record the exact image and keep it available; a Compose file does not retain image bytes. For named-volume installations, back up the stopped volume rather than assuming a host `data/` directory exists. Do not copy a live SQLite main file without its WAL. The `db-backup` CLI creates consistent snapshots.

To upgrade, verify the selected new image and use guided migration into a new directory. For an in-place Compose upgrade, first rehearse the copied recovery set, update the pinned digest, pull and start only the intended service. Startup checks the data key and applies checked migrations with pre-migration snapshots. It does not make database downgrades compatible.

If an upgrade fails, stop the new service and restore the old database/configuration with its matching image. Never remove migration ledger entries or point an old binary at a newer schema. Recovered copies can contain old authority: review sessions, invitations, schedules, webhook intake and waiting jobs before reconnecting managed hosts. Never run both copies against the same hosts.

Back up remote application files, volumes and Vault data separately. Test `/health/ready`, named login, server list/grants and expected schedules after recovery. Keep recovery materials out of support tickets and Git.

## Uninstall

Stop and remove only this controller's Compose services with `docker compose down`. This retains bind-mounted `data/`, `.env` and recovery copies; it does not delete remote apps, stop registered hosts or remove their SSH accounts/keys.

Take and verify an offline recovery set before deliberately deleting local installation data. For named volumes, `docker compose down --volumes` deletes the controller volume: use it only when you intend permanent data loss. Revoke Nexus's remote SSH keys and integration credentials separately if retiring it. Remove proxy/DNS configuration only after confirming it is no longer needed.
