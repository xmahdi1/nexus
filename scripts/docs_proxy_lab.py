#!/usr/bin/env python3
"""Validate the documented HTTPS proxies using the existing disposable SSH image.

All requests stay inside one network-disabled container. No host configuration,
network port, Docker socket or certificate is shared with the fixture.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="nexus:disposable-ssh-lab")
    args = parser.parse_args()
    document = (ROOT / "DEPLOYMENT.md").read_text()
    nginx = re.search(r"```nginx\n(.*?)\n```", document, re.S).group(1)
    caddy = next(
        block
        for block in re.findall(r"```text\n(.*?)\n```", document, re.S)
        if "reverse_proxy" in block
    )
    container = subprocess.check_output(
        DOCKER
        + [
            "run",
            "-d",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "64",
            "--memory",
            "256m",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=32m",
            "--entrypoint",
            "/bin/sh",
            args.image,
            "-c",
            "sleep infinity",
        ],
        text=True,
    ).strip()

    def run(*command, data=None):
        result = subprocess.run(
            DOCKER + ["exec", "-i", container, *command],
            input=data,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
        )
        if result.returncode:
            print(result.stdout)
            result.check_returncode()
        return result.stdout

    def put(path, data):
        run("sh", "-c", "cat > " + path, data=data)

    try:
        with tempfile.TemporaryDirectory(prefix="nexus-docs-tls-") as directory:
            cert, key = [Path(directory) / n for n in ("cert.pem", "key.pem")]
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=nexus.example.com",
                    "-addext",
                    "subjectAltName=DNS:nexus.example.com",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                ],
                check=True,
                capture_output=True,
            )
            put("/tmp/cert.pem", cert.read_text())
            put("/tmp/key.pem", key.read_text())
            run("chmod", "600", "/tmp/key.pem")
        put(
            "/tmp/upstream.py",
            """from http.server import BaseHTTPRequestHandler, HTTPServer
import json
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  data=json.dumps({name:self.headers.get(name) for name in ['Host','Origin','X-Forwarded-Proto','X-Forwarded-For','X-Real-IP']}).encode()
  self.send_response(200); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
 def log_message(self,*args):pass
HTTPServer(('127.0.0.1',8090),Handler).serve_forever()
""",
        )
        subprocess.run(
            DOCKER + ["exec", "-d", container, "python3", "/tmp/upstream.py"], check=True
        )
        nginx = (
            nginx.replace("listen 443 ssl", "listen 8443 ssl")
            .replace("/etc/letsencrypt/live/nexus.example.com/fullchain.pem", "/tmp/cert.pem")
            .replace("/etc/letsencrypt/live/nexus.example.com/privkey.pem", "/tmp/key.pem")
        )
        put(
            "/tmp/nginx.conf",
            "user root; pid /tmp/nginx.pid; error_log stderr; events {} http { access_log off; client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fastcgi; uwsgi_temp_path /tmp/uwsgi; scgi_temp_path /tmp/scgi;\n"
            + nginx
            + "\n}\n",
        )
        print(run("nginx", "-t", "-c", "/tmp/nginx.conf").strip())
        run("nginx", "-c", "/tmp/nginx.conf")
        caddy = caddy.replace(
            "nexus.example.com {", "nexus.example.com:9443 {\n    tls /tmp/cert.pem /tmp/key.pem"
        )
        put("/tmp/Caddyfile", "{\n admin off\n auto_https off\n}\n" + caddy)
        print(
            run(
                "env",
                "XDG_DATA_HOME=/tmp/caddy",
                "XDG_CONFIG_HOME=/tmp/caddy",
                "caddy",
                "validate",
                "--config",
                "/tmp/Caddyfile",
                "--adapter",
                "caddyfile",
            ).strip()
        )
        run(
            "env",
            "XDG_DATA_HOME=/tmp/caddy",
            "XDG_CONFIG_HOME=/tmp/caddy",
            "caddy",
            "start",
            "--config",
            "/tmp/Caddyfile",
            "--adapter",
            "caddyfile",
        )
        for name, port in [("nginx", 8443), ("Caddy", 9443)]:
            origin = f"https://nexus.example.com:{port}"
            for attempt in range(20):
                try:
                    result = json.loads(
                        run(
                            "curl",
                            "--fail",
                            "--silent",
                            "--show-error",
                            "--cacert",
                            "/tmp/cert.pem",
                            "--resolve",
                            f"nexus.example.com:{port}:127.0.0.1",
                            "--header",
                            "Origin: " + origin,
                            "--header",
                            "X-Forwarded-Proto: http",
                            "--header",
                            "X-Forwarded-For: 192.0.2.99",
                            "--header",
                            "X-Real-IP: 192.0.2.100",
                            origin + "/api/probe",
                        )
                    )
                    break
                except subprocess.CalledProcessError:
                    if attempt == 19:
                        raise
                    time.sleep(0.1)
            if (
                result["Host"] != f"nexus.example.com:{port}"
                or result["Origin"] != origin
                or result["X-Forwarded-Proto"] != "https"
                or result["X-Forwarded-For"] != "127.0.0.1"
                or result["X-Real-IP"] != "127.0.0.1"
            ):
                raise RuntimeError(
                    name + " did not preserve origin/host or replace untrusted forwarded headers"
                )
            print(
                name
                + " HTTPS example passed with a trusted fixture certificate and replaced forwarded headers."
            )
    finally:
        subprocess.run(DOCKER + ["rm", "-f", container], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
