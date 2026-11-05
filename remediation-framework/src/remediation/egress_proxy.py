"""Tiny allowlisting forward proxy (CONNECT for HTTPS, absolute-URI GET for HTTP). Sandbox containers sit on an `--internal` docker network
with NO route out; this proxy (attached to both that network and the egress network) is their only way to reach the allowlisted registry hosts.
Run:  python -m remediation.egress_proxy --allow repo1.maven.org,crates.io --port 3128"""
from __future__ import annotations
import argparse, asyncio, logging, re

log = logging.getLogger("egress")


def host_allowed(host: str, allow: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in (x.lower().lstrip(".") for x in allow))


async def _pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data); await w.drain()
    except Exception: pass
    finally:
        try: w.close()
        except Exception: pass


async def handle(reader, writer, allow, ports=(80, 443)):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        line = head.split(b"\r\n", 1)[0].decode("latin1")
        method, target, _ = line.split(" ", 2)
        if method == "CONNECT":
            host, _, port = target.rpartition(":"); port = int(port or 443)
        else:
            m = re.match(r"^http://([^/:]+)(?::(\d+))?(/.*)?$", target)
            if not m: raise ValueError("only absolute http:// URIs are proxied")
            host, port = m.group(1), int(m.group(2) or 80)
        if not host_allowed(host, allow) or port not in ports:
            log.warning("DENY %s %s:%s", method, host, port)
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"); await writer.drain(); writer.close(); return
        up_r, up_w = await asyncio.open_connection(host, port)
        if method == "CONNECT": writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n"); await writer.drain()
        else: up_w.write(head)
        await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
    except Exception as e:
        log.debug("proxy error: %s", e)
        try: writer.close()
        except Exception: pass


async def serve(allow, host="0.0.0.0", port=3128):   # nosec
    srv = await asyncio.start_server(lambda r, w: handle(r, w, allow), host, port)
    async with srv: await srv.serve_forever()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--allow", required=True); ap.add_argument("--port", type=int, default=3128)
    a = ap.parse_args(); logging.basicConfig(level=logging.INFO)
    asyncio.run(serve([x for x in a.allow.split(",") if x], port=a.port))
