#!/usr/bin/env python3
"""Serve the browser test on http://localhost:8765 and print what it reports."""
import http.server, pathlib

PAGE = pathlib.Path(__file__).with_name("index.html")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(PAGE.read_bytes())

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", 0)), 4096)
        print(self.rfile.read(length).decode(errors="replace"), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
