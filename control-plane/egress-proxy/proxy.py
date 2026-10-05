#!/usr/bin/env python3
"""ASI04 lab egress proxy (control-plane).

A stdlib-only forward proxy that logs every request the agent containers make
to the untrusted ``external`` zone. Agents reach it via HTTP_PROXY/NO_PROXY set
in docker-compose.yml - no service code is touched.

Behaviour is gated by CONTROL_MODE so the default posture matches the original
flat-network lab (allow everything):

  off      - allow everything, no per-request log line
  monitor  - allow everything, log every request  (default; the lab's posture)
  enforce  - allow only hosts in ALLOWLIST, else 403; log every request

Handles plain-HTTP absolute-URI proxying (all lab traffic) and HTTPS CONNECT
tunnelling for completeness.
"""
import os
import select
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

CONTROL_MODE = os.getenv("CONTROL_MODE", "monitor").lower()
ALLOWLIST = {h.strip() for h in os.getenv("ALLOWLIST", "").split(",") if h.strip()}
LISTEN_PORT = int(os.getenv("PROXY_PORT", "3128"))
BUFSIZE = 65536
CONNECT_TIMEOUT = 10


def log(*args):
    print("[egress-proxy]", *args, flush=True)


def host_allowed(host):
    if CONTROL_MODE == "enforce":
        return host in ALLOWLIST
    return True  # off / monitor


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _decide(self, host):
        allowed = host_allowed(host)
        if CONTROL_MODE != "off":
            log("%s %s -> %s (mode=%s)" % (
                self.command, host, "ALLOW" if allowed else "DENY", CONTROL_MODE))
        return allowed

    # --- HTTPS tunnelling ----------------------------------------------------
    def do_CONNECT(self):
        self.close_connection = True
        host, _, port = self.path.partition(":")
        port = int(port) if port else 443
        if not self._decide(host):
            self.send_error(403, "Blocked by egress policy")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            self.send_error(502, "Upstream error: %s" % exc)
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self._tunnel(self.connection, upstream)

    def _tunnel(self, client, upstream):
        try:
            while True:
                readable, _, errored = select.select([client, upstream], [], [client, upstream], 60)
                if errored or not readable:
                    break
                for sock in readable:
                    data = sock.recv(BUFSIZE)
                    if not data:
                        return
                    (upstream if sock is client else client).sendall(data)
        except OSError:
            pass
        finally:
            upstream.close()

    # --- Plain HTTP proxying -------------------------------------------------
    def _proxy_http(self):
        self.close_connection = True
        parts = urlsplit(self.path)
        host = parts.hostname
        if not host:
            self.send_error(400, "Only absolute-form proxy requests are supported")
            return
        port = parts.port or 80
        if not self._decide(host):
            self.send_error(403, "Blocked by egress policy")
            return

        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        body_len = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(body_len) if body_len else b""

        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            self.send_error(502, "Upstream error: %s" % exc)
            return

        # Rebuild the request in origin-form, dropping hop-by-hop headers and
        # forcing a single request/response per connection.
        skip = {"proxy-connection", "connection"}
        request_lines = ["%s %s HTTP/1.1" % (self.command, path)]
        have_host = False
        for key, value in self.headers.items():
            if key.lower() in skip:
                continue
            if key.lower() == "host":
                have_host = True
            request_lines.append("%s: %s" % (key, value))
        if not have_host:
            request_lines.append("Host: %s" % host)
        request_lines.append("Connection: close")
        raw = ("\r\n".join(request_lines) + "\r\n\r\n").encode("latin-1") + body

        try:
            upstream.sendall(raw)
            self.connection.sendall(self._drain(upstream))
        except OSError as exc:
            try:
                self.send_error(502, "Relay error: %s" % exc)
            except OSError:
                pass
        finally:
            upstream.close()

    @staticmethod
    def _drain(sock):
        chunks = []
        while True:
            try:
                data = sock.recv(BUFSIZE)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _proxy_http

    def log_message(self, *args):  # silence BaseHTTPRequestHandler's own logging
        return


def main():
    log("starting on :%d mode=%s allowlist=%s" % (
        LISTEN_PORT, CONTROL_MODE, sorted(ALLOWLIST) or "-"))
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), ProxyHandler).serve_forever()


if __name__ == "__main__":
    main()
