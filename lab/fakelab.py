#!/usr/bin/env python3
"""Local emulation of the three lab services, for development and tests without Docker or Tor.

It serves the same web roots as the Docker lab and reproduces the server behaviour that matters
to the scanner: status pages, Server banners, default error pages, dotfile mapping.
(The real lab runs Apache and Nginx behind a Tor hidden-service container; see docker-compose.yml.)

  python lab/fakelab.py                     # 18081 apache-leaky, 18082 nginx-leaky, 18083 hardened
  python lab/fakelab.py --fixed apache:status,apache:git     # simulate the operator's fixes
"""
from __future__ import annotations

import argparse
import mimetypes
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).parent
APACHE = "Apache/2.4.58 (Ubuntu)"
NGINX = "nginx/1.24.0"

APACHE_STATUS = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Apache Status</title></head><body>
<h1>Apache Server Status for {host} (via 127.0.0.1)</h1>
<dl><dt>Server Version: {ver}</dt>
<dt>Server MPM: event</dt>
<dt>Server Built: 2026-01-12T15:07:41</dt></dl><hr />
<dl><dt>Current Time: Sunday, 20-Dec-2026 10:14:09 UTC</dt>
<dt>Restart Time: Sunday, 20-Dec-2026 09:00:01 UTC</dt>
<dt>Parent Server Config. Generation: 1</dt>
<dt>Server uptime:  1 hour 14 minutes 8 seconds</dt>
<dt>Total accesses: 412 - Total Traffic: 3.1 MB</dt>
<dt>1 requests currently being processed, 49 idle workers</dt></dl>
<table border="0"><tr><th>Srv</th><th>PID</th><th>Acc</th><th>M</th><th>CPU</th><th>SS</th><th>Req</th><th>Dur</th><th>Conn</th><th>Child</th><th>Slot</th><th>Client</th><th>Protocol</th><th>VHost</th><th>Request</th></tr>
<tr><td><b>0-0</b></td><td>41</td><td>0/57/57</td><td>_</td><td>0.02</td><td>12</td><td>0</td><td>0</td><td>0.0</td><td>0.30</td><td>0.30</td><td>203.0.113.10</td><td>http/1.1</td><td nowrap>portal.northwind-demo.net:80</td><td nowrap>GET /index.html HTTP/1.1</td></tr>
<tr><td><b>0-0</b></td><td>41</td><td>0/22/22</td><td>_</td><td>0.01</td><td>31</td><td>0</td><td>0</td><td>0.0</td><td>0.10</td><td>0.10</td><td>127.0.0.1</td><td>http/1.1</td><td nowrap>site1.com:80</td><td nowrap>GET /services.html HTTP/1.1</td></tr>
<tr><td><b>1-0</b></td><td>41</td><td>0/19/19</td><td>_</td><td>0.01</td><td>44</td><td>0</td><td>0</td><td>0.0</td><td>0.09</td><td>0.09</td><td>127.0.0.1</td><td>http/1.1</td><td nowrap>site2.com:80</td><td nowrap>GET /about.html HTTP/1.1</td></tr>
<tr><td><b>2-0</b></td><td>41</td><td>0/3/3</td><td>W</td><td>0.00</td><td>0</td><td>0</td><td>0</td><td>0.0</td><td>0.00</td><td>0.00</td><td>127.0.0.1</td><td>http/1.1</td><td nowrap>localhost:80</td><td nowrap>GET /server-status HTTP/1.1</td></tr>
</table><hr />
<address>{ver} Server at {host} Port 80</address></body></html>
"""

NGINX_STATUS = "Active connections: 3 \nserver accepts handled requests\n 1042 1042 2318 \nReading: 0 Writing: 1 Waiting: 2 \n"

APACHE_404 = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n"
              "</head><body>\n<h1>Not Found</h1>\n<p>The requested URL {path} was not found on this server.</p>\n<hr>\n"
              "<address>{ver} Server at {host} Port 80</address>\n</body></html>\n")
NGINX_404 = ("<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n"
             "<hr><center>{ver}</center>\n</body>\n</html>\n")

SERVICES = {
    "apache": dict(dir="svc-apache-leaky", server=APACHE, port=18081),
    "nginx": dict(dir="svc-nginx-leaky", server=NGINX, port=18082),
    "hardened": dict(dir="svc-hardened", server="nginx", port=18083),
}


def make_handler(key: str, fixed: set[str]):
    spec = SERVICES[key]
    web = ROOT / spec["dir"] / "www"

    class H(BaseHTTPRequestHandler):
        server_version = spec["server"]
        sys_version = ""

        def version_string(self):
            return spec["server"]

        def log_message(self, *a):
            pass

        def _send(self, code, body: bytes, ctype="text/html; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            host = self.headers.get("Host", "localhost").split(":")[0]
            ver = spec["server"]
            if key == "apache" and path == "/server-status" and "status" not in fixed:
                return self._send(200, APACHE_STATUS.format(host=host, ver=ver).encode())
            if key == "nginx" and path == "/nginx_status" and "status" not in fixed:
                return self._send(200, NGINX_STATUS.encode(), "text/plain")
            if key == "apache" and path == "/server-status":
                return self._send(403, APACHE_404.format(path=path, ver=ver, host=host).replace("Not Found", "Forbidden").encode())
            rel = path.lstrip("/")
            hidden = {"apache": {".git": "git"}, "nginx": {".env": "env"}}.get(key, {})
            parts = rel.split("/")
            if parts[0] in hidden and hidden[parts[0]] in fixed:
                parts = ["__blocked__"]
            elif parts[0] in (".git", ".env"):
                parts[0] = "dot-" + parts[0][1:]
            f = (web.joinpath(*parts) if parts != [""] else web / "index.html")
            if parts[0].startswith("dot-") and parts[0] not in ("dot-git", "dot-env"):
                f = web / "__none__"
            if f.is_dir():
                f = f / "index.html"
            try:
                f.resolve().relative_to(web.resolve())
            except ValueError:
                f = web / "__none__"
            if f.is_file():
                ctype = mimetypes.guess_type(str(f))[0] or "application/octet-stream"
                if f.name in ("HEAD", "config", "description"):
                    ctype = "text/plain"
                return self._send(200, f.read_bytes(), ctype)
            tpl = APACHE_404 if key == "apache" else NGINX_404
            return self._send(404, tpl.format(path=path, ver=ver, host=host).encode())

        do_HEAD = do_GET

    return H


def start(fixed: set[tuple[str, str]] | None = None, host="127.0.0.1", ports: dict | None = None):
    """Start all three servers in threads. Returns ({name: url}, [servers])."""
    fixed = fixed or set()
    urls, servers = {}, []
    for key, spec in SERVICES.items():
        port = (ports or {}).get(key, spec["port"])
        srv = ThreadingHTTPServer((host, port), make_handler(key, {f for k, f in fixed if k == key}))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        urls[spec["dir"]] = f"http://{host}:{srv.server_address[1]}"
        servers.append(srv)
    return urls, servers


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixed", default="", help="e.g. apache:status,apache:git,nginx:env")
    a = ap.parse_args()
    fixed = {tuple(x.split(":")) for x in a.fixed.split(",") if x}
    urls, servers = start(fixed)
    print("fakelab running (Ctrl-C to stop):")
    for name, url in urls.items():
        print(f"  {name:<18} {url}")
    with open(ROOT / "targets.local.txt", "w") as f:
        for name, url in urls.items():
            f.write(f"{url.split('//')[1]} {name}\n")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
