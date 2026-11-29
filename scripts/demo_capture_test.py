#!/usr/bin/env python3
"""Exercise the demo proxy on owned loopback listeners, without Docker."""

from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
from threading import Thread
import unittest

from demo_capture import forward_to


@contextmanager
def listener(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


class DemoProxyTests(unittest.TestCase):
    def test_headers_are_generated_and_only_login_gets_a_session_cookie(self):
        token = secrets.token_hex(32)

        class Upstream(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html\r\nX-Injected: fixture")
                self.send_header("Cache-Control", "public, max-age=3600")
                self.send_header("Set-Cookie", "unrelated=fixture; Domain=example.test")
                self.send_header("Set-Cookie", f"nexus_session={token}; Domain=example.test")
                self.end_headers()
                self.wfile.write(b"{}")

            do_POST = do_GET

            def log_message(self, *_args):
                pass

        with listener(Upstream) as upstream, listener(BaseHTTPRequestHandler) as proxy:
            origin = f"127.0.0.1:{proxy.server_port}"
            proxy.RequestHandlerClass = forward_to("127.0.0.1", upstream.server_port, origin)
            for method, path, content_type in (
                ("GET", "/api/auth/me", "application/json"),
                ("GET", "/assets/fixture.js", "text/javascript"),
                ("POST", "/api/auth/login", "application/json"),
            ):
                with self.subTest(method=method, path=path):
                    connection = http.client.HTTPConnection("127.0.0.1", proxy.server_port)
                    try:
                        connection.request(method, path)
                        response = connection.getresponse()
                        response.read()
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.getheader("Content-Type"), content_type)
                        self.assertEqual(response.getheader("Cache-Control"), "no-store")
                        self.assertIsNone(response.getheader("X-Injected"))
                        cookies = response.headers.get_all("Set-Cookie", [])
                        if method == "POST":
                            self.assertEqual(
                                cookies,
                                [
                                    f"nexus_session={token}; Path=/; HttpOnly; Secure; SameSite=Strict"
                                ],
                            )
                        else:
                            self.assertEqual(cookies, [])
                    finally:
                        connection.close()

    def test_privileged_routes_and_foreign_origins_never_reach_the_upstream(self):
        requests = []

        class Upstream(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(200)
                self.end_headers()

            do_POST = do_GET
            do_PUT = do_GET

            def log_message(self, *_args):
                pass

        with listener(Upstream) as upstream, listener(BaseHTTPRequestHandler) as proxy:
            origin = f"127.0.0.1:{proxy.server_port}"
            proxy.RequestHandlerClass = forward_to("127.0.0.1", upstream.server_port, origin)
            for method, path, headers in (
                ("PUT", "/api/servers/edge/inventory/documentation", {}),
                ("POST", "/api/servers/edge/execute", {}),
                ("POST", "/api/servers/not-demo/test", {}),
                ("GET", "/ws/terminal/edge", {}),
                ("GET", "/api/servers/edge/files", {}),
                ("PUT", "/api/settings/tools/jobSupervision", {}),
                ("POST", "/api/backups/nexus/policies/" + "e" * 32 + "/runs", {}),
                ("PUT", "/api/servers/edge/inventory/resources/" + "d" * 64 + "/documentation", {}),
                ("GET", "/api/auth/me", {"Host": "example.test"}),
                ("GET", "/api/auth/me", {"Origin": "https://example.test"}),
                ("GET", "/assets/../.env", {}),
            ):
                with self.subTest(method=method, path=path):
                    connection = http.client.HTTPConnection("127.0.0.1", proxy.server_port)
                    try:
                        connection.request(method, path, headers=headers)
                        response = connection.getresponse()
                        response.read()
                        self.assertEqual(response.status, 403)
                    finally:
                        connection.close()
        self.assertEqual(requests, [])

    def test_only_owned_demo_writes_are_forwarded(self):
        requests = []

        class Upstream(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append(
                    (self.command, self.path, self.rfile.read(int(self.headers["Content-Length"])))
                )
                self.send_response(200)
                self.end_headers()

            do_PUT = do_POST

            def log_message(self, *_args):
                pass

        paths = [
            ("POST", "/api/servers/edge/test"),
            ("PUT", "/api/settings/tools/ansible"),
            ("PUT", "/api/servers/edge/inventory/resources/" + "c" * 64 + "/documentation"),
            ("POST", "/api/backups/nexus/discover"),
            ("POST", "/api/backups/nexus/policies"),
        ]
        with listener(Upstream) as upstream, listener(BaseHTTPRequestHandler) as proxy:
            origin = f"127.0.0.1:{proxy.server_port}"
            proxy.RequestHandlerClass = forward_to("127.0.0.1", upstream.server_port, origin)
            for method, path in paths:
                with self.subTest(method=method, path=path):
                    connection = http.client.HTTPConnection("127.0.0.1", proxy.server_port)
                    try:
                        connection.request(method, path, body=b"{}")
                        response = connection.getresponse()
                        response.read()
                        self.assertEqual(response.status, 200)
                    finally:
                        connection.close()
        self.assertEqual(requests, [(method, path, b"{}") for method, path in paths])


if __name__ == "__main__":
    unittest.main()
