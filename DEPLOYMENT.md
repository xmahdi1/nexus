# Deploy Nexus

## Choose an installation method

The latest release is **0.1.0-rc.1** for Linux AMD64 and ARM64. Some features in source builds await the next release.

- [Guided installer](#guided-install-and-migration): download a signed image and prepare the installation.
- [Docker Compose](#manual-docker-compose): manage the same image and configuration yourself.
- [Source build](CONTRIBUTING.md): compile unreleased changes with `scripts/deploy.py --build`.

The first two don't need Go or Node.js.

## Requirements

Use a Linux host with local Docker Engine, Compose v2, Python 3 and persistent storage. Image verification needs [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/).

Run setup as a regular user with Docker access. That access gives control over the host, so use a trusted account. Remote Docker endpoints are not supported.

Budget around 1 GiB of RAM to start, then monitor usage. This is planning guidance, not a measured minimum. Leave disk space for the image, database and recovery copies. Builds and backup work may need more.

Your servers need SSH access from Nexus; file editing also needs SFTP. Install tools such as Docker or Ansible on the relevant server and give its SSH account the required permissions.

The Nexus container runs without root, privileged mode or the host Docker socket. Mount only its required data and configuration.

## Guided install and migration

Download `deploy.py` and `SHA256SUMS` from the exact [release](https://github.com/xmahdi1/nexus/releases/tag/v0.1.0-rc.1), check the installer checksum as shown in [README](README.md#guided-installation), review it, then run:

```sh
python3 deploy.py --release 0.1.0-rc.1 --directory "$HOME/nexus"
```

Choose **new**, an empty folder and a local port. Setup verifies the signed image, creates private credentials and storage, then starts Nexus. Configure DNS, firewall rules and HTTPS separately.

The development installer also defaults to the published image. Use `--build` for source builds. Its `--image` option accepts an already trusted local test image and skips registry signature verification.

To move an installation, choose **migrate** and provide:

1. The existing `.env` with its original encryption key.
2. The old container name and database path inside it; or the stopped native executable and database.
3. A new empty folder and an available port.

Migration upgrades a database copy and keeps rollback files in `recovery/`. It preserves your key and saved tool choices. Keep the old controller stopped; never run both copies against the same hosts.

## Manual Docker Compose

Install **0.1.0-rc.1** without building from source. Check the [requirements](#requirements), then use a regular Linux account.

### 1. Verify and download the image

Cosign checks that the image was signed by the Nexus release workflow:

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

### 2. Create your configuration

Enter a password when prompted. Setup saves the password hash and encryption key in a private `.env` file. Your user and group IDs let the container read its files without making them public:

```sh
docker run --rm -it --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD,target=/setup" \
  "$image" setup --env-file /setup/.env
printf '\nNEXUS_UID=%s\nNEXUS_GID=%s\nNEXUS_TRUST_PROXY=true\n' "$(id -u)" "$(id -g)" >> .env
```

### 3. Create `compose.yaml`

Use the same verified image digest:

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

### 4. Create your administrator and start Nexus

Run these commands before the first sign-in:

```sh
docker compose config --quiet
docker compose run --rm --no-deps nexus owner-bootstrap --from-env owner
docker compose run --rm --no-deps nexus owner-activate owner
docker compose up -d
docker compose ps
docker compose logs --tail 100 nexus
```

Sign in as `owner` with your chosen password after [setting up HTTPS](#secure-access). The owner commands prepare the database without opening a listener.

Your database lives in `./data`; its encryption key is in `.env`. Keep them together when backing up.


## Secure access

Put an HTTPS reverse proxy in front of Nexus. The installation listens on `127.0.0.1:8090`; keep that backend private.

Set `NEXUS_TRUST_PROXY=true` only when the proxy replaces forwarded IP and scheme headers. It must also pass the original Host and WebSocket upgrades. Keep unrelated workloads off the backend network.

### Caddy

Run Caddy v2 on the same host. Point your domain at that host and allow the ports Caddy needs for certificates. Replace `nexus.example.com`:

```text
nexus.example.com {
    reverse_proxy 127.0.0.1:8090 {
        header_up X-Real-IP {remote_host}
    }
}
```

The explicit `X-Real-IP` replacement prevents a client-supplied value from becoming the address used for rate limiting. Caddy supplies forwarded scheme/IP headers; review the complete trust chain if another proxy sits in front.

### nginx

Obtain a TLS certificate using your usual certificate process. Add this to nginx's `http` context and replace the domain and certificate paths:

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

### Check before signing in

Validate with `nginx -t` or `caddy validate --config /etc/caddy/Caddyfile` before reloading your own proxy. These examples assume the proxy runs on the host; a separate proxy container needs an explicitly private network and the appropriate service upstream instead of its own loopback.

### Private access

An existing VPN can provide a private route to the HTTPS proxy. Caddy `tls internal` is an option for a private hostname when you securely distribute and trust its CA on client devices. Do not disable certificate verification or expose cleartext management endpoints to work around access errors. Nexus does not yet provision an overlay VPN for its own dashboard.

A direct browser visit to the Docker loopback-published cleartext port can return `https_required`: the bridge peer inside the container is not loopback. `/health/ready` is a local readiness endpoint, not evidence that login through HTTPS works.


For certificate provisioning, use your existing DNS/certificate administration process. See [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https) and [nginx WebSocket proxying](https://nginx.org/en/docs/http/websocket.html).

## First sign-in

Open your Nexus HTTPS address:

| Installation | Sign in with |
| --- | --- |
| Manual Compose above | Username `owner` and your chosen password |
| rc.1 guided installer | Leave Username empty and use your setup password. Activate a named owner below before inviting anyone. |
| Newer source build | The username and password chosen during setup |

Enable MFA in **Settings → Security** and save the recovery codes privately.

Newer builds open a short guide for your account, security settings, tools and first server. Reopen it from **Settings → Getting started**.

To connect a host, open **Servers → Add Server**. Use a dedicated SSH account, install its public key and verify the host key through a trusted channel. Save and test the connection. Inside the Nexus container, `localhost` refers to Nexus itself.

### Fresh source builds

Builds showing `setupOwner: true` in `nexus version` support:

```sh
nexus setup --env-file .env --owner owner --db nexus.db
```

Both files must be new. This creates the administrator before the service starts. Never run fresh setup on an existing database or replace its encryption key to fix a login problem.

## First owner and additional accounts

For an older installation, take a [recovery copy](#recover-or-roll-back), then run these commands from its installation folder:

```sh
docker compose stop nexus
docker compose run --rm --no-deps nexus owner-bootstrap --from-env owner
docker compose run --rm --no-deps nexus owner-activate owner
docker compose up -d
```

Sign in as `owner` with your existing password and MFA. Activation keeps existing access rules and signs out the old administrator sessions. Bootstrap alone does not enable named login. Invite other users through account settings.

## Configuration

Setup writes these values to `.env`. Environment values take precedence. Restart Nexus after changing startup settings; tool switches in **Settings → Tools** apply immediately.

| Variable | Default | Meaning and example |
| --- | --- | --- |
| `NEXUS_PASSWORD_HASH` | Required | Bcrypt hash generated by `nexus setup`. Keep it single-quoted in `.env` so Compose does not interpret `$`. Never insert a plaintext password. |
| `NEXUS_ENCRYPTION_KEY` | Required | Base64-encoded 32-byte data key generated by setup. Preserve it with its matching database; a replacement cannot decrypt existing credentials. |
| `NEXUS_PORT` | `8080` | Internal listener port. Manual Compose keeps this at 8080 and publishes only `127.0.0.1:8090`. |
| `NEXUS_BIND_ADDRESS` | Unset | Optional native listener IP, for example `127.0.0.1`. Leave unset inside the container so the published port can reach it. |
| `NEXUS_DB_PATH` | Native `nexus.db`; image `/data/nexus.db` | Database path. A relative native path uses the current working directory. Changing it can accidentally start an empty installation. |
| `NEXUS_STATIC_DIR` | Unset | External frontend assets for development. Production builds embed the UI; normally leave unset. |
| `NEXUS_TRUST_PROXY` | `false` | Use `true` only behind a trusted proxy that replaces forwarded scheme/IP headers. Keep direct backend access private. |
| `NEXUS_SESSION_IDLE_TTL` | `12h` | Idle session expiry; example `4h`. |
| `NEXUS_SESSION_ABSOLUTE_TTL` | `168h` | Maximum session lifetime; example `72h`. Both TTLs must be `1m`–`720h`, and idle must not exceed absolute. |
| `NEXUS_BACKUP_WORK_ROOT` | `backup-work` beside the DB | Absolute private local work/cache/restore directory when configured, for example `/data/backup-work`. Keep separate from repository storage. Remote backup work uses `/var/lib/nexus-backups`. |
| `NEXUS_ACME_DIRECTORY_URL` | Let's Encrypt production | Optional HTTPS Certbot directory. For tests use `https://acme-staging-v02.api.letsencrypt.org/directory`. Caddy has its own independent CA policy. |
| `NEXUS_ACME_CA_FILE` | Unset | Private CA bundle path on each managed host, for example `/etc/nexus/acme-ca.pem`. Requires an explicit ACME directory; this is not a controller-host path. |
| `NEXUS_TOTP_ENABLED` | `false` | Legacy configured-administrator MFA state. Named users enroll MFA in Settings instead. |
| `NEXUS_TOTP_SECRET` | Unset | Existing legacy TOTP secret, paired with its enabled state. Do not publish, replace or copy it into examples. |

Named-user passwords and MFA are stored in the database. Keep the original configured password hash for compatible maintenance and recovery.

The Compose example's `NEXUS_UID` and `NEXUS_GID` set file ownership. They are not application settings. Don't use `chmod 777` to fix an ownership mismatch.

Optional tools are enabled in **Settings → Tools**. Personal checkboxes only hide navigation; users still need roles and the relevant host software.

## Recover or roll back

### 1. Save a recovery copy

Stop Nexus before copying its database. Keep the database, matching key/configuration, Compose file and exact old image together.

For the [manual Compose installation](#manual-docker-compose):

```sh
docker compose stop nexus
install -d -m 0700 ../nexus-recovery
cp -p .env compose.yaml ../nexus-recovery/
cp -a data ../nexus-recovery/data
docker image inspect --format '{{.Id}}' "$(docker compose images -q nexus)"
docker compose up -d
```

Check that each copy succeeded and record the image ID. Keep the image itself available too.

For named volumes, back up the stopped volume instead of a host `data/` folder. Use `db-backup` for a consistent SQLite snapshot; copying only a live database file can miss writes in its WAL file.

### 2. Install the update

Verify the new image, then use [guided migration](#guided-install-and-migration) to move into a new folder. It keeps the old installation for rollback.

For an in-place Compose update, test your recovery copy first. Change the pinned image digest, pull it and start the Nexus service. Startup checks the key and applies database migrations.

### 3. Check it works

Check `/health/ready`, sign in, open the server list and review permissions and schedules. Back up remote application files, volumes and Vault data separately.

### If you need to roll back

1. Stop the new service.
2. Restore the old database and matching configuration.
3. Start them with the exact old image or executable.

Never point an old binary at the upgraded database or delete migration records. Never run both controllers against the same hosts.

A restored database can bring back old sessions, invitations and waiting jobs. Review them before reconnecting hosts. Keep recovery files out of Git and support tickets.

## Uninstall

From the installation folder, stop and remove its containers:

```sh
docker compose down
```

Your database, `.env` and recovery copies remain. Remote applications and servers keep running.

Before deleting any saved data, [make and test a recovery copy](#recover-or-roll-back). For named volumes, `docker compose down --volumes` permanently deletes the controller volume.

If retiring Nexus entirely, revoke its SSH keys and integration credentials. Remove its proxy and DNS entries when no longer needed.
