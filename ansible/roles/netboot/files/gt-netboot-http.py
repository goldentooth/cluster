#!/usr/bin/python3
"""Read-only image server for the Pi 4 netboot (ansible role netboot).
Logs every request except the peer's health checks of /pi4.img.size (one every 2 s)."""
import functools
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class H(SimpleHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        if self.path == "/pi4.img.size" and str(code) == "200":
            return
        super().log_request(code, size)


if __name__ == "__main__":
    port, root = int(sys.argv[1]), sys.argv[2]
    ThreadingHTTPServer(("0.0.0.0", port), functools.partial(H, directory=root)).serve_forever()
