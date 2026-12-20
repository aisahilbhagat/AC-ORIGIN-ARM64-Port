#!/usr/bin/env python3
"""Minimal HTTP Range server for Phase 4 bootstrap device smoke tests."""
import argparse
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    root = Path(".")
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stdout.write("HTTP %s - %s\n" % (self.address_string(), fmt % args))
        sys.stdout.flush()

    def _resolve(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            path = "/manifest.json"
        candidate = (self.root / path.lstrip("/")).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    def do_GET(self):
        target = self._resolve()
        if not target:
            self.send_error(404, "not found")
            return

        size = target.stat().st_size
        start, end = 0, size - 1
        code = 200
        header = self.headers.get("Range")
        if header:
            match = re.fullmatch(r"bytes=(\d*)-(\d*)", header.strip())
            if not match:
                self.send_error(400, "bad range")
                return
            first, last = match.group(1), match.group(2)
            if first == "":
                start = max(0, size - int(last))
            else:
                start = int(first)
                if last:
                    end = min(int(last), size - 1)
            if start >= size or start > end:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            code = 206

        length = end - start + 1
        self.send_response(code)
        self.send_header("Content-Type",
                         "application/json" if target.suffix == ".json"
                         else "application/octet-stream")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if code == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        with open(target, "rb") as stream:
            stream.seek(start)
            remaining = length
            while remaining > 0:
                chunk = stream.read(min(256 * 1024, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--bind", default="127.0.0.1")
    args = parser.parse_args()

    Handler.root = Path(args.root).resolve()
    print(f"serving {Handler.root} on http://{args.bind}:{args.port}/", flush=True)
    ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
