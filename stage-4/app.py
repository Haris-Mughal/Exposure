"""HTTP entry point for the Exposure Stage 4 service."""
from __future__ import annotations

import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import service
import store


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1.0"
    timeout = 60

    def log_message(self, format, *args):  # noqa: A002 - silence access log
        pass

    def _read_body(self) -> bytes:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except (TypeError, ValueError):
            return b""
        if length <= 0:
            return b""
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _respond(self, status: int, body) -> None:
        if body is None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if isinstance(body, (bytes, bytearray)):
            payload = bytes(body)
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        payload = json.dumps(body, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _handle(self, method: str) -> None:
        try:
            body = self._read_body()
        except Exception:
            self.close_connection = True
            return
        parts = urlsplit(self.path)
        try:
            status, resp = self.server.service.handle(
                method, parts.path, parts.query, self.headers, body)
        except service.ApiError as error:
            status, resp = error.status, error.body()
        except Exception:
            traceback.print_exc(file=sys.stderr)
            status, resp = 500, {"error": {"code": "internal",
                                           "message": "internal error"}}
        try:
            self._respond(status, resp)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_OPTIONS(self):
        self._handle("OPTIONS")

    def do_HEAD(self):
        try:
            self._read_body()
        except Exception:
            pass
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256


def build_server(port: int | None = None) -> Server:
    if port is None:
        port = int(os.environ.get("PORT", "8080"))
    state_store = store.Store()
    svc = service.Service(state_store)
    httpd = Server(("0.0.0.0", port), Handler)
    httpd.service = svc
    return httpd


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    httpd = build_server(port)
    print(f"exposure listening on 0.0.0.0:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
