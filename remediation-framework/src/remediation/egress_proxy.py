"""Tiny allowlisting forward proxy (CONNECT for HTTPS, absolute-URI GET for HTTP). Sandbox containers sit on an `--internal` docker network
with NO route out; this proxy (attached to both that network and the egress network) is their only way to reach the allowlisted registry hosts.
Run:  python -m remediation.egress_proxy --allow repo1.maven.org,crates.io --port 3128"""
from __future__ import annotations
import argparse, asyncio, ipaddress, logging, re, socket

log = logging.getLogger("egress")


def host_allowed(host: str, allow: list[str]) -> bool:
    """EXACT host match (case-insensitive, trailing dot ignored): `github.com` admits github.com only, not
    gist.github.com or uploads.github.com; `nuget.org` does not admit www.nuget.org. Every subdomain a registry needs
    is listed explicitly (scripts/sandbox_net.sh ALLOW).
    Accepted residual risk (codebuild-review.md Finding 2): this is NOT exfiltration-proof. A CONNECT proxy sees only
    host:port, so an install script holding its own token can still push or publish the work tree through any allowed
    host (git push to github.com, npm publish, crates/rubygems/NuGet push). Closing that needs TLS inspection."""
    host = host.lower().rstrip(".")
    return any(host == a for a in (x.lower().rstrip(".") for x in allow))


def blocked_address(ip: str) -> bool:
    """Never connect here, whatever name resolved to it: link-local (169.254.0.0/16, fe80::/10: the EC2 metadata
    service and CodeBuild's/ECS's container credentials endpoint 169.254.170.2), the IPv6 metadata address, loopback,
    unspecified, multicast and reserved ranges. Registries are public; a name resolving here is rebinding or misuse."""
    a = ipaddress.ip_address(ip)
    if getattr(a, "ipv4_mapped", None): a = a.ipv4_mapped
    return (a.is_link_local or a.is_loopback or a.is_unspecified or a.is_multicast or a.is_reserved
            or a in ipaddress.ip_network("fd00:ec2::/32"))


async def _getaddrinfo(host, port):
    return await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)


async def safe_addresses(host: str, port: int) -> list[str]:
    """host's resolved addresses that are not blocked, in resolver order (connect to THESE, not the name, so the check
    and the connection see the same answer). Empty when every address is blocked or the name does not resolve."""
    try:
        infos = await _getaddrinfo(host, port)
    except OSError:
        return []
    out = []
    for info in infos:
        ip = info[4][0]
        if blocked_address(ip): log.warning("DENY %s resolved to blocked address %s", host, ip)
        elif ip not in out: out.append(ip)
    return out


async def resolve_safe(host: str, port: int) -> str | None:
    ips = await safe_addresses(host, port)
    return ips[0] if ips else None


async def _connect_any(ips: list[str], port: int):
    """open_connection to each safe address in turn (as open_connection(host) tries each resolved address)."""
    err = None
    for ip in ips:
        try: return await asyncio.open_connection(ip, port)
        except OSError as e: err = e
    raise err or OSError("no address")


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
        ips = await safe_addresses(host, port)
        if not ips:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"); await writer.drain(); writer.close(); return
        up_r, up_w = await _connect_any(ips, port)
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
