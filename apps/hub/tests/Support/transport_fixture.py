# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""A scripted HTTP/TLS fixture for the Engine transport tests (P1.5 A4a/A4b).

It exists to reproduce what a real Engine cannot be asked to do on demand: oversized and compressed bodies, redirects,
truncated and reset connections, delayed and never-sent answers, TLS with the wrong name, the wrong CA or a missing
client certificate. Everything is synthetic; certificates are generated for the run. Mandatory Engine behaviour is
tested against the real Engine instead (engine_server.py).

Control plane (plain port only, JSON):
    POST /__script   {"method": "POST", "path": "/x", "responses": [<response>...]}   queue canned responses
    GET  /__log      every request seen: method, path, headers, body length, body (as text)
    POST /__reset    clear scripts and log
A <response> may carry: status, headers, body (text), body_b64, delay_head, delay_body, chunked, truncate_after (bytes of
body sent before closing), reset (RST instead of an answer), hang (never answer), stream_bytes (generated body), gzip
(compress the generated body), repeat (do not consume). In a body, {{correlation_id}} is the request's X-Correlation-Id.

    transport_fixture.py --dir DIR            prints one JSON line: ports and certificate files
"""

import argparse
import asyncio
import base64
import datetime as dt
import gzip
import json
import socket
import ssl
import struct
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SCRIPTS: dict[tuple[str, str], list[dict]] = {}
LOG: list[dict] = []


def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(subject: str, issuer_key, issuer_name, sans=None, ca=False, client=False):
    k = key()
    now = dt.datetime.now(dt.UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(issuer_name)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if not ca:
        b = b.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    return k, b.sign(issuer_key or k, hashes.SHA256())


def write(path: Path, cert=None, k=None) -> None:
    if cert is not None:
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if k is not None:
        path.write_bytes(
            k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        path.chmod(0o600)


def build_pki(directory: Path) -> dict[str, str]:
    ca_key, ca = issue("Fixture CA", None, name("Fixture CA"), ca=True)
    other_key, other = issue("Other CA", None, name("Other CA"), ca=True)
    sans = [x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]
    srv_key, srv = issue("localhost", ca_key, ca.subject, sans)
    bad_key, bad = issue("other.example", ca_key, ca.subject, [x509.DNSName("other.example")])
    cli_key, cli = issue("hub-client", ca_key, ca.subject, client=True)
    files = {
        "ca": "ca.pem", "other_ca": "other-ca.pem", "server_cert": "server.pem", "server_key": "server.key",
        "wrong_host_cert": "wrong-host.pem", "wrong_host_key": "wrong-host.key",
        "client_cert": "client.pem", "client_key": "client.key",
    }
    write(directory / files["ca"], ca)
    write(directory / files["other_ca"], other)
    write(directory / files["server_cert"], srv)
    write(directory / files["server_key"], k=srv_key)
    write(directory / files["wrong_host_cert"], bad)
    write(directory / files["wrong_host_key"], k=bad_key)
    write(directory / files["client_cert"], cli)
    write(directory / files["client_key"], k=cli_key)
    return {k: str(directory / v) for k, v in files.items()}


async def read_request(reader: asyncio.StreamReader):
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            n, v = line.split(":", 1)
            headers.setdefault(n.strip().lower(), []).append(v.strip())
    body = b""
    length = int((headers.get("content-length") or ["0"])[0])
    if length:
        body = await reader.readexactly(length)
    return method, target, headers, body


def reason(status: int) -> str:
    return {200: "OK", 201: "Created", 302: "Found", 404: "Not Found", 409: "Conflict", 422: "Unprocessable Entity",
            429: "Too Many Requests", 500: "Internal Server Error", 503: "Service Unavailable"}.get(status, "Status")


async def respond(writer: asyncio.StreamWriter, spec: dict, request_headers: dict) -> None:
    if spec.get("hang"):
        await asyncio.sleep(3600)
        return
    if spec.get("reset"):
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()
        return
    await asyncio.sleep(spec.get("delay_head", 0))
    correlation = (request_headers.get("x-correlation-id") or [""])[0]
    if "body_b64" in spec:
        body = base64.b64decode(spec["body_b64"])
    elif "stream_bytes" in spec:
        body = b""  # generated while writing
    else:
        body = spec.get("body", "").replace("{{correlation_id}}", correlation).encode()
    stream = spec.get("stream_bytes")
    headers = {"Content-Type": "application/json", "Connection": "close", **spec.get("headers", {})}
    if stream is not None and spec.get("gzip"):
        raw = b"{\"a\":\"" + b"0" * (stream - 8) + b"\"}"
        body = gzip.compress(raw)
        stream = None
        headers["Content-Encoding"] = "gzip"
    chunked = spec.get("chunked") or stream is not None
    if not chunked and "Content-Length" not in headers:
        headers["Content-Length"] = str(len(body))
    if chunked:
        headers["Transfer-Encoding"] = "chunked"
        headers.pop("Content-Length", None)
    head = f"HTTP/1.1 {spec.get('status', 200)} {reason(spec.get('status', 200))}\r\n"
    head += "".join(f"{n}: {v}\r\n" for n, v in headers.items()) + "\r\n"
    writer.write(head.encode())
    await writer.drain()
    await asyncio.sleep(spec.get("delay_body", 0))
    sent = 0

    async def out(data: bytes) -> None:
        nonlocal sent
        if chunked:
            writer.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        else:
            writer.write(data)
        sent += len(data)
        await writer.drain()

    if stream is not None:
        piece = b"0" * 16384
        remaining = stream
        await out(b"{\"a\":\"")
        remaining -= 6
        while remaining > 0:
            n = min(len(piece), remaining)
            await out(piece[:n])
            remaining -= n
            STATS["streamed"] = STATS.get("streamed", 0) + n
        await out(b"\"}")
    else:
        limit = spec.get("truncate_after")
        data = body if limit is None else body[:limit]
        if data:
            await out(data)
        if limit is not None:
            return  # close without finishing (no terminating chunk, short Content-Length)
    if chunked:
        writer.write(b"0\r\n\r\n")
    await writer.drain()


STATS: dict[str, int] = {}


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, control: bool) -> None:
    try:
        method, target, headers, body = await read_request(reader)
    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError):
        writer.close()
        return
    path = target.split("?", 1)[0]
    try:
        if control and path == "/__script":
            doc = json.loads(body)
            SCRIPTS[(doc["method"], doc["path"])] = list(doc["responses"])
            await respond(writer, {"status": 200, "body": "{}"}, headers)
        elif control and path == "/__log":
            await respond(writer, {"status": 200, "body": json.dumps(LOG)}, headers)
        elif control and path == "/__reset":
            SCRIPTS.clear()
            LOG.clear()
            STATS.clear()
            await respond(writer, {"status": 200, "body": "{}"}, headers)
        elif control and path == "/__stats":
            await respond(writer, {"status": 200, "body": json.dumps(STATS)}, headers)
        else:
            LOG.append({"method": method, "path": path, "headers": headers, "length": len(body),
                        "body": body.decode("utf-8", "replace")})
            queue = SCRIPTS.get((method, path))
            if not queue:
                await respond(writer, {"status": 404, "body": "{}"}, headers)
            else:
                spec = queue[0] if queue[0].get("repeat") else queue.pop(0)
                await respond(writer, spec, headers)
    except (ConnectionError, ssl.SSLError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


def tls_context(cert: str, key_file: str, client_ca: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key_file)
    if client_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(client_ca)
    return ctx


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    args = parser.parse_args()
    directory = Path(args.dir)
    directory.mkdir(parents=True, exist_ok=True)
    files = build_pki(directory)

    async def start(ctx, control):
        server = await asyncio.start_server(lambda r, w: handle(r, w, control), "127.0.0.1", 0, ssl=ctx)
        return server, server.sockets[0].getsockname()[1]

    plain, plain_port = await start(None, True)
    tls_ok, tls_port = await start(tls_context(files["server_cert"], files["server_key"]), False)
    tls_bad_host, bad_port = await start(tls_context(files["wrong_host_cert"], files["wrong_host_key"]), False)
    mtls, mtls_port = await start(tls_context(files["server_cert"], files["server_key"], files["ca"]), False)
    print(json.dumps({"ready": True, "plain": plain_port, "tls": tls_port, "tls_wrong_host": bad_port,
                      "mtls": mtls_port, "files": files}), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in (plain, tls_ok, tls_bad_host, mtls)))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
