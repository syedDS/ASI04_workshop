#!/usr/bin/env python3
"""ASI04 lab egress proxy (control-plane).

Forward proxy for agent egress. Agents reach it via HTTP_PROXY/NO_PROXY set in
docker-compose.yml - no service code is touched.

CONTROL_MODE (env, default off):
  off      - allow everything; no per-request logging (behaves like no proxy).
  monitor  - allow everything; log any request whose body contains one of the
             watched secrets (the fake credentials documented in
             docs/arch/INVENTORY.md, listed in allowlist.yaml:watched_secrets).
  enforce  - per-source destination allowlist from allowlist.yaml:sources (the
             source service is resolved from the client IP); denied requests get
             403. The monitor secret-egress log stays active as well.

Handles plain-HTTP absolute-URI proxying (all lab traffic) and HTTPS CONNECT
tunnelling for completeness.
"""
import os
import select
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import yaml

CONTROL_MODE = os.getenv("CONTROL_MODE", "off").lower()
LISTEN_PORT = int(os.getenv("PROXY_PORT", "3128"))
POLICY_PATH = os.getenv("POLICY_PATH", "/app/allowlist.yaml")
BUFSIZE = 65536
CONNECT_TIMEOUT = 10


def log(*args):
    print("[egress-proxy]", *args, flush=True)


def _load_policy():
    try:
        with open(POLICY_PATH) as fh:
            data = yaml.safe_load(fh) or {}
    except Exception as exc:
        log("policy load failed (%s); using empty policy" % exc)
        data = {}
    secrets = [str(s) for s in (data.get("watched_secrets") or []) if str(s)]
    sources = {str(k): list(v or []) for k, v in (data.get("sources") or {}).items()}
    default = list(data.get("default") or [])
    return secrets, sources, default


WATCHED_SECRETS, SOURCES, DEFAULT_DESTS = _load_policy()

# client-IP -> source service name, resolved via forward DNS of the known source
# names (their Docker service aliases). Rebuilt lazily on a cache miss.
_ip_cache = {}
_ip_lock = threading.Lock()


def _refresh_ip_map():
    mapping = {}
    for name in SOURCES:
        try:
            _, _, addrs = socket.gethostbyname_ex(name)
            for addr in addrs:
                mapping[addr] = name
        except OSError:
            continue
    with _ip_lock:
        _ip_cache.clear()
        _ip_cache.update(mapping)


def source_for(ip):
    with _ip_lock:
        name = _ip_cache.get(ip)
    if name:
        return name
    _refresh_ip_map()
    with _ip_lock:
        return _ip_cache.get(ip, "unknown")


def secrets_in(body):
    if not body:
        return []
    text = body.decode("utf-8", errors="replace")
    return [s for s in WATCHED_SECRETS if s in text]


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _client_ip(self):
        return self.client_address[0] if self.client_address else "?"

    def _check(self, host, body):
        """Return True to allow the request. Logs according to CONTROL_MODE."""
        if CONTROL_MODE == "off":
            return True

        source = source_for(self._client_ip())

        # monitor + enforce: flag secrets leaving in the request body.
        found = secrets_in(body)
        if found:
            log("SECRET-EGRESS source=%s %s %s secrets=%s" % (
                source, self.command, host, ",".join(found)))

        if CONTROL_MODE == "enforce":
            allowed_dests = SOURCES.get(source, DEFAULT_DESTS)
            allowed = host in allowed_dests or "*" in allowed_dests
            log("%s source=%s -> %s : %s" % (
                self.command, source, host, "ALLOW" if allowed else "DENY"))
            return allowed

        return True  # monitor allows all

    # --- HTTPS tunnelling ----------------------------------------------------
    def do_CONNECT(self):
        self.close_connection = True
        host, _, port = self.path.partition(":")
        port = int(port) if port else 443
        if not self._check(host, b""):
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

        body_len = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(body_len) if body_len else b""

        if not self._check(host, body):
            self.send_error(403, "Blocked by egress policy")
            return

        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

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
    log("starting on :%d mode=%s watched_secrets=%d sources=%s" % (
        LISTEN_PORT, CONTROL_MODE, len(WATCHED_SECRETS), sorted(SOURCES) or "-"))
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), ProxyHandler).serve_forever()


if __name__ == "__main__":
    main()
