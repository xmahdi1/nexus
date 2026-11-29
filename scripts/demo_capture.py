#!/usr/bin/env python3
"""Capture the real Nexus UI using a disposable, local Docker image."""

import argparse
import base64
from contextlib import ExitStack
import http.client
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import subprocess
from threading import Thread
import time
from urllib.parse import urlsplit

import bcrypt

ROOT = Path(__file__).resolve().parents[1]
READ_PATHS = {
    "/",
    "/login",
    "/dashboard",
    "/servers",
    "/servers/edge",
    "/explorer",
    "/search",
    "/services",
    "/favicon.ico",
    "/logo.svg",
    "/icons/icon.png",
    "/api/auth/permissions",
    "/api/auth/me",
    "/api/features",
    "/api/servers",
    "/api/servers/edge",
    "/api/servers/edge/inventory",
    "/api/servers/edge/inventory/policy",
    "/api/servers/edge/inventory/history",
    "/api/servers/edge/inventory/relationships",
    "/api/inventory/explorer",
    "/api/inventory/search",
    f"/api/servers/edge/inventory/resources/{'c' * 64}/documentation",
    f"/api/servers/edge/inventory/resources/{'c' * 64}/documentation/revisions",
    "/api/monitor/status",
    "/api/services",
}
ASSET_TYPES = {
    ".css": "text/css",
    ".ico": "image/x-icon",
    ".js": "text/javascript",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}
SEED = r"""
import json
import sqlite3
with sqlite3.connect('/data/nexus.db') as db:
    db.executemany(
        "INSERT INTO servers(id,name,host,port,username,tags) VALUES(?,?,?,?,?,?)",
        [
            ('edge', 'Edge gateway', '192.0.2.12', 22, 'fixture', 'edge,production'),
            ('build', 'Build host', '192.0.2.22', 22, 'fixture', 'ci,staging'),
            ('archive', 'Archive node', '192.0.2.31', 22, 'fixture', 'storage'),
        ],
    )
    db.executemany(
        "INSERT INTO services(id,name,url,description,category,sort_order) VALUES(?,?,?,?,?,?)",
        [
            ('grafana', 'Grafana', 'https://metrics.example.test', 'Host metrics and alerts', 'Operations', 1),
            ('registry', 'Container registry', 'https://registry.example.test', 'Build artifacts', 'Development', 2),
            ('backups', 'Backup reports', 'https://backup.example.test', 'Nightly backup status', 'Operations', 3),
        ],
    )
    operator = db.execute("SELECT id FROM users WHERE username='demo'").fetchone()[0]
    db.execute("DELETE FROM role_grants WHERE principal_kind='user' AND principal_id=?", (operator,))
    db.execute("INSERT INTO roles(id,name) VALUES('demo-viewer','Demo viewer')")
    db.executemany(
        "INSERT INTO role_permissions(role_id,permission_key) VALUES('demo-viewer',?)",
        [(key,) for key in ('servers.read', 'metrics.read', 'services.read', 'inventory.read', 'inventory.export')],
    )
    db.execute(
        "INSERT INTO role_grants(id,principal_id,principal_kind,role_id,scope_type,scope_id,created_by,created_at) "
        "VALUES('demo-viewer',?,'user','demo-viewer','global','','demo-fixture',CURRENT_TIMESTAMP)",
        (operator,),
    )
    db.execute(
        "INSERT INTO discovery_runs(id,server_id,actor_id,status,started_at,finished_at) "
        "VALUES('demo-scan','edge',?,'succeeded',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
        (operator,),
    )
    db.executemany(
        "INSERT INTO inventory_collection_sources(run_id,source,server_id,status,collected_at) "
        "VALUES('demo-scan',?,'edge','ok',CURRENT_TIMESTAMP)",
        [(source,) for source in ('ssh', 'systemd', 'docker', 'docker-network', 'nginx')],
    )
    assets = [
        ('a', 'host', 'edge-gateway', 'ssh'),
        ('b', 'service', 'nginx.service', 'systemd'),
        ('c', 'container', 'notes-web', 'docker'),
        ('d', 'container', 'notes-worker', 'docker'),
        ('e', 'compose_project', 'notes', 'docker'),
        ('f', 'docker_network', 'notes_default', 'docker-network'),
        ('1', 'proxy_route', 'notes.example.test', 'nginx'),
    ]
    db.executemany(
        "INSERT INTO inventory_resources(id,server_id,kind,natural_key,display_name,source,fingerprint,first_seen_at,last_seen_at,last_verified_at,data_state,last_run_id) "
        "VALUES(?,'edge',?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','demo-scan')",
        [(key * 64, kind, label, label, source, 'fixture') for key, kind, label, source in assets],
    )
    db.execute(
        "INSERT INTO inventory_hosts VALUES(?,?,?,?)",
        ('a' * 64, 'edge-gateway', 'Debian GNU/Linux 12', '6.1.0'),
    )
    db.execute(
        "INSERT INTO inventory_services VALUES(?,?,?,?,?)",
        ('b' * 64, 'nginx.service', 'loaded', 'active', 'running'),
    )
    db.executemany(
        "INSERT INTO inventory_containers(resource_id,engine_id,image,state,health,compose_project) "
        "VALUES(?,?,?,'running','healthy','notes')",
        [('c' * 64, '2' * 64, 'ghcr.io/example/notes:1.5'), ('d' * 64, '3' * 64, 'ghcr.io/example/notes-worker:1.5')],
    )
    db.execute("INSERT INTO inventory_compose_projects VALUES(?,'notes')", ('e' * 64,))
    db.execute(
        "INSERT INTO inventory_docker_networks VALUES(?,?,'notes_default','bridge','local')",
        ('f' * 64, '4' * 64),
    )
    db.execute(
        "INSERT INTO inventory_proxy_routes VALUES(?,'nginx','notes.example.test','/','prefix',443,1,?)",
        ('1' * 64, json.dumps(['127.0.0.1:8080'])),
    )
    links = [
        ('a', 'b', 'manages', 'systemd'),
        ('a', 'c', 'runs', 'docker'),
        ('a', 'd', 'runs', 'docker'),
        ('a', '1', 'has_proxy_route', 'nginx'),
        ('c', 'e', 'belongs_to_project', 'docker'),
        ('d', 'e', 'belongs_to_project', 'docker'),
        ('c', 'f', 'attached_to_network', 'docker'),
        ('d', 'f', 'attached_to_network', 'docker'),
    ]
    db.executemany(
        "INSERT INTO inventory_relationships(id,server_id,source_id,target_id,kind,source,first_seen_at,last_verified_at,data_state,last_run_id) "
        "VALUES(?,'edge',?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'fresh','demo-scan')",
        [(f'{i:064x}', a * 64, b * 64, kind, source) for i, (a, b, kind, source) in enumerate(links, 1)],
    )
    db.executemany(
        "INSERT INTO inventory_asset_documents(resource_id,revision,notes,updated_at) "
        "VALUES(?,?,?,datetime('now',?))",
        [
            ('c' * 64, 1, '## Maintenance\nRestart the container and check the home page.', '-2 days'),
            ('c' * 64, 2, '## Maintenance\nRestart during the maintenance window. Check /health and confirm queued jobs resume.', '-1 day'),
        ],
    )
"""


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, **kwargs)


def session_cookie(headers):
    for value in headers.get_all("Set-Cookie", ()):
        cookie = SimpleCookie()
        try:
            cookie.load(value)
            if "nexus_session" not in cookie:
                continue
            token = bytes.fromhex(cookie["nexus_session"].value)
        except (CookieError, ValueError):
            continue
        if len(token) == 32:
            return f"nexus_session={token.hex()}; Path=/; HttpOnly; Secure; SameSite=Strict"
    return None


def forward_to(host, port, origin):
    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def do_PUT(self):
            self.forward()

        def forward(self):
            target = urlsplit(self.path)
            path = target.path
            if self.headers.get("Host") != origin or (
                self.headers.get("Origin", f"http://{origin}") != f"http://{origin}"
            ):
                self.send_error(403)
                return
            read = path in READ_PATHS or re.fullmatch(r"/assets/[A-Za-z0-9_.-]+", path)
            login = self.command == "POST" and path == "/api/auth/login"
            if not login and (self.command != "GET" or not read):
                self.send_error(403)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(400)
                return
            if not 0 <= size <= 4096 or self.headers.get("Transfer-Encoding"):
                self.send_error(400)
                return
            headers = {
                "Host": origin,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-For": "127.0.0.1",
                "Origin": f"https://{origin}",
            }
            for name in ("Cookie", "Content-Type"):
                if name in self.headers:
                    headers[name] = self.headers[name]
            conn = http.client.HTTPConnection(host, port, timeout=5)
            try:
                path_with_query = path + ("?" + target.query if target.query else "")
                conn.request(
                    self.command, path_with_query, self.rfile.read(size) if size else None, headers
                )
                result = conn.getresponse()
                data = result.read()
                self.send_response(result.status)
                content_type = (
                    "application/json"
                    if path.startswith("/api/")
                    else ASSET_TYPES.get(Path(path).suffix, "text/html; charset=utf-8")
                )
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-store")
                if login and (cookie := session_cookie(result.headers)) is not None:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (OSError, http.client.HTTPException):
                self.send_error(502)
            finally:
                conn.close()

        def log_message(self, *_args):
            pass

    return Proxy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="already built local Nexus image")
    parser.add_argument("output", type=Path, help="directory for PNG and GIF output")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    image = docker(
        "image", "inspect", "--format", "{{.Id}}", args.image, capture_output=True
    ).stdout.strip()
    name = f"nexus-demo-{secrets.token_hex(5)}"
    password = secrets.token_urlsafe(24)
    config = {
        "NEXUS_PASSWORD_HASH": bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode(),
        "NEXUS_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
        "NEXUS_TRUST_PROXY": "true",
        "NEXUS_TOTP_ENABLED": "false",
        "NEXUS_PORT": "8080",
        "NEXUS_ENABLE_INVENTORY": "true",
    }
    env = {**os.environ, **config}
    config_args = [argument for key in config for argument in ("--env", key)]
    with ExitStack() as cleanup:
        docker("network", "create", "--internal", name, stdout=subprocess.DEVNULL)
        cleanup.callback(docker, "network", "rm", name, stdout=subprocess.DEVNULL)
        docker(
            "run",
            "-d",
            "--name",
            name,
            "--network",
            name,
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "100",
            "--cpus",
            "1",
            "--memory",
            "256m",
            "--tmpfs",
            "/data:rw,noexec,nosuid,size=64m,uid=1000,gid=1000,mode=0700",
            *config_args,
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            "sleep infinity",
            env=env,
            stdout=subprocess.DEVNULL,
        )
        cleanup.callback(docker, "rm", "-f", name, stdout=subprocess.DEVNULL)
        commands = (
            ("db-migrate", "/data/nexus.db"),
            ("owner-bootstrap", "--from-env", "--display-name", "Demo operator", "demo"),
            ("owner-activate", "demo"),
        )
        for command in commands:
            docker("exec", name, "./nexus", *command, stdout=subprocess.DEVNULL)
        docker("exec", "-i", name, "python3", "-", input=SEED)
        docker("exec", "-d", name, "./nexus")
        host = docker(
            "inspect",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            name,
            capture_output=True,
        ).stdout.strip()
        for _ in range(50):
            conn = http.client.HTTPConnection(host, 8080, timeout=0.5)
            try:
                conn.request("GET", "/health/ready")
                if conn.getresponse().status == 200:
                    break
            except OSError:
                pass
            finally:
                conn.close()
            time.sleep(0.2)
        else:
            raise RuntimeError("Nexus demo did not become ready")
        proxy = cleanup.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler))
        origin = f"127.0.0.1:{proxy.server_port}"
        proxy.RequestHandlerClass = forward_to(host, 8080, origin)
        thread = Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        cleanup.callback(proxy.shutdown)
        subprocess.run(
            ["node", str(ROOT / "scripts/demo_capture.mjs"), str(output)],
            check=True,
            env={**os.environ, "NEXUS_LAB_URL": f"http://{origin}", "NEXUS_LAB_PASSWORD": password},
        )


if __name__ == "__main__":
    main()
