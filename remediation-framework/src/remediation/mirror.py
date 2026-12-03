"""Hermetic registry mirror: serves PEP 503 simple index + npm packuments + a /meta endpoint.

Used by tests/demo (built from fixtures/packages) and in docker-compose as the sandbox's only egress target.
Real deployments point at Artifactory/CodeArtifact instead; the contract the pipeline relies on is:
  GET /simple/<name>/                 (pip)
  GET /<npm-name>                     (npm packument)
  GET /meta/<pypi|npm>/<name>         ({"versions":[{"version","published_at","provenance"}]})
"""
from __future__ import annotations
import hashlib, io, json, tarfile, threading, zipfile, base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _wheel(name: str, ver: str, src: Path) -> tuple[str, bytes]:
    norm = name.replace("-", "_")
    fn = f"{norm}-{ver}-py3-none-any.whl"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for f in src.rglob("*"):
            if f.is_file() and f.name != "REQUIRES":
                z.writestr(str(f.relative_to(src)), f.read_bytes())
        di = f"{norm}-{ver}.dist-info"
        req = src / "REQUIRES"       # optional: one requirement per line, published as Requires-Dist
        needs = "".join(f"Requires-Dist: {l}\n" for l in req.read_text().splitlines() if l.strip()) if req.is_file() else ""
        z.writestr(f"{di}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n{needs}")
        z.writestr(f"{di}/WHEEL", "Wheel-Version: 1.0\nGenerator: mirror\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr(f"{di}/RECORD", "")
    return fn, buf.getvalue()


def _tgz(name: str, ver: str, src: Path) -> bytes:
    import gzip
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as t:
        pj = json.dumps({"name": name, "version": ver, "main": "index.js"}).encode()
        for arc, data in [("package/package.json", pj), ("package/index.js", (src / "index.js").read_bytes())]:
            ti = tarfile.TarInfo(arc); ti.size = len(data); ti.mtime = 0
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class Mirror:
    def __init__(self, packages_dir: Path, port: int = 0, host: str = "127.0.0.1"):
        self.reg = json.loads((packages_dir / "registry.json").read_text())
        self.files: dict[str, bytes] = {}
        self.pyfiles: dict[str, dict[str, str]] = {}
        self.packuments: dict[str, dict] = {}
        for key, vers in self.reg.items():
            eco, name = key.split("/")
            for ver in vers:
                src = packages_dir / eco / name / ver
                if eco == "pypi":
                    fn, data = _wheel(name, ver, src)
                    self.files[f"/files/{fn}"] = data
                    self.pyfiles.setdefault(name, {})[fn] = hashlib.sha256(data).hexdigest()
        outer = self
        self._pk_dir = packages_dir

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, body, ctype="application/json"):
                self.send_response(code); self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_GET(self):
                p = self.path.split("?")[0]
                if p.startswith("/simple/"):
                    name = p.strip("/").split("/")[1].lower().replace("_", "-")
                    if name not in outer.pyfiles: return self._send(404, b"nf")
                    links = "".join(f'<a href="/files/{fn}#sha256={h}">{fn}</a><br>' for fn, h in outer.pyfiles[name].items())
                    return self._send(200, f"<html><body>{links}</body></html>".encode(), "text/html")
                if p.startswith("/files/") and p in outer.files:
                    return self._send(200, outer.files[p], "application/octet-stream")
                if p.startswith("/meta/"):
                    _, _, eco, name = p.split("/", 3)
                    vers = outer.reg.get(f"{eco}/{name}")
                    if vers is None: return self._send(404, b"{}")
                    return self._send(200, json.dumps({"versions": [{"version": v, "published_at": t + "T00:00:00Z",
                                                                      "provenance": True} for v, t in vers.items()]}).encode())
                if p.startswith("/tarballs/"):
                    _, _, name, ver = p.split("/")[:4]; ver = ver.replace(".tgz", "")[len(name) + 1:]
                    return self._send(200, _tgz(name, ver, outer._pk_dir / "npm" / name / ver), "application/octet-stream")
                name = p.lstrip("/")
                vers = outer.reg.get(f"npm/{name}")
                if vers is not None:
                    host = self.headers.get("Host")
                    out = {"name": name, "dist-tags": {"latest": max(vers, key=lambda s: tuple(map(int, s.split("."))))}, "versions": {}, "time": {}}
                    for v, t in vers.items():
                        tb = _tgz(name, v, outer._pk_dir / "npm" / name / v)
                        out["versions"][v] = {"name": name, "version": v, "dist": {
                            "tarball": f"http://{host}/tarballs/{name}/{name}-{v}.tgz",
                            "shasum": hashlib.sha1(tb, usedforsecurity=False).hexdigest(),  # npm "shasum" is SHA-1 by protocol
                            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(tb).digest()).decode()}}
                        out["time"][v] = t + "T00:00:00.000Z"
                    return self._send(200, json.dumps(out).encode())
                self._send(404, b"nf")

        self.httpd = ThreadingHTTPServer((host, port), H)
        self.port = self.httpd.server_address[1]
        self.url = f"http://{host}:{self.port}"
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self): self._t.start(); return self
    def stop(self): self.httpd.shutdown(); self.httpd.server_close()
    def __enter__(self): return self.start()
    def __exit__(self, *a): self.stop()


if __name__ == "__main__":   # python -m remediation.mirror <packages_dir> <port>
    import sys, time
    m = Mirror(Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 4873, host="0.0.0.0").start()  # nosec
    print("mirror on", m.url, flush=True)
    while True: time.sleep(3600)
