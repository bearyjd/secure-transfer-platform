#!/usr/bin/env python3
"""Ask a drop, or a port, and report what came back. It judges nothing: suite.py
does.

    probe.py http --address ADDRESS --port PORT --drop-name NAME
                  --server-ca FILE --server-cert FILE
                  [--client-cert FILE --client-key FILE] [--expect-refusal]
    probe.py tcp  --address ADDRESS --port PORT

`http` reads a JSON array of [method, target] pairs from standard input and
sends each on a connection of its own, with an empty body. Before any HTTP byte
it requires, as the platform's clients do: TLS 1.3, a chain to the given CA, the
address in the certificate, the pinned certificate byte for byte, and the drop's
name and not the other drop's.

With --expect-refusal it first waits for the server to refuse the client
certificate, which TLS 1.3 does after the client's handshake has ended, and sends
the request only if nothing is said in that time.

One line of JSON is printed. Outcomes of `http`:

    answered          an HTTP answer arrived
    tls-refused       after passing the checks above, the server sent a TLS alert
                      about the client certificate
    server-untrusted  the server failed a check above; nothing was sent
    error             anything else, an alert during the handshake included; it
                      shows nothing either way

Outcomes of `tcp`: connected, no-answer (nothing came back in time), refused (the
host answered that nothing listens), error.

Python's ssl module does the cryptography. Exit status: 0 reported, 2 refused to
start.
"""
import argparse
import hashlib
import http.client
import json
import select
import socket
import ssl
import sys
import time

DROP_NAMES = ("high-drop.synthetic.invalid", "low-drop.synthetic.invalid")
# The alerts by which a server says it will not take the client's certificate,
# or the lack of one, as OpenSSL names them.
CERTIFICATE_ALERTS = frozenset((
    "TLSV13_ALERT_CERTIFICATE_REQUIRED",
    "SSLV3_ALERT_BAD_CERTIFICATE",
    "SSLV3_ALERT_CERTIFICATE_UNKNOWN",
    "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE",
    "TLSV1_ALERT_UNKNOWN_CA",
    "TLSV1_ALERT_ACCESS_DENIED",
))
BODY_LIMIT = 4 << 20
TIMEOUT = 30
REFUSAL_WAIT = 10
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


def observation(method, target, outcome, detail="", status=None, code=None, receipts=None, digest=None):
    return {"method": method, "target": target, "outcome": outcome, "detail": detail[:300],
            "status": status, "code": code, "receipts": receipts, "body_sha256": digest}


def context(server_ca, client_cert=None, client_key=None):
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    made.minimum_version = made.maximum_version = ssl.TLSVersion.TLSv1_3
    made.verify_mode = ssl.CERT_REQUIRED
    made.check_hostname = True
    made.load_verify_locations(cafile=server_ca)
    made.set_alpn_protocols(["http/1.1"])
    if client_cert:
        made.load_cert_chain(client_cert, client_key)
    return made


def untrusted(connection, pinned, drop_name):
    """Why the server is not the drop asked for, or "" if it is."""
    if connection.getpeercert(binary_form=True) != pinned:
        return "the certificate is not the pinned one"
    names = [value for kind, value in connection.getpeercert().get("subjectAltName", ()) if kind == "DNS"]
    if drop_name not in names:
        return "the certificate does not name the drop"
    for name in names:
        if name.lower().rstrip(".") in DROP_NAMES and name.lower().rstrip(".") != drop_name:
            return "the certificate names the other drop"
    return ""


def failure(exc):
    if isinstance(exc, ssl.SSLError) and exc.reason in CERTIFICATE_ALERTS:
        return "tls-refused", exc.reason
    return "error", f"{type(exc).__name__}: {getattr(exc, 'reason', None) or exc}"


def await_refusal(connection, wait):
    """(outcome, detail) if the server says something within the wait, else
    None."""
    end = time.monotonic() + wait
    connection.setblocking(False)
    try:
        while True:
            try:
                data = connection.recv(1)
            except ssl.SSLWantReadError:
                remaining = end - time.monotonic()
                if remaining <= 0 or not select.select([connection], [], [], remaining)[0]:
                    return None
                continue
            except OSError as exc:
                return failure(exc)
            return "error", "the connection was closed without an alert" if not data else "data before a request"
    finally:
        connection.settimeout(TIMEOUT)


def parse_answer(method, target, status, body):
    code = receipts = None
    try:
        value = json.loads(body.decode())
        if isinstance(value, dict):
            if set(value) == {"code"} and isinstance(value["code"], str):
                code = value["code"][:64]
            if set(value) == {"receipts"} and isinstance(value["receipts"], list):
                receipts = len(value["receipts"])
    except (ValueError, RecursionError):
        pass
    return observation(method, target, "answered", status=status, code=code, receipts=receipts,
                       digest=hashlib.sha256(body).hexdigest())


def ask(args, tls, pinned, method, target):
    try:
        raw = socket.create_connection((args.address, args.port), timeout=TIMEOUT)
    except OSError as exc:
        return observation(method, target, "error", f"connect: {type(exc).__name__}: {exc}")
    with raw:
        try:
            connection = tls.wrap_socket(raw, server_hostname=args.address)
        except ssl.SSLCertVerificationError as exc:
            return observation(method, target, "server-untrusted", str(exc))
        except OSError as exc:
            # Never a refusal: no check of the server has passed yet, and TLS 1.3
            # refuses a client certificate only after this handshake has ended.
            return observation(method, target, "error", f"handshake: {failure(exc)[1]}")
        with connection:
            problem = untrusted(connection, pinned, args.drop_name)
            if problem:
                return observation(method, target, "server-untrusted", problem)
            if args.expect_refusal:
                said = await_refusal(connection, args.wait)
                if said:
                    return observation(method, target, *said)
            request = (f"{method} {target} HTTP/1.1\r\nHost: {args.address}:{args.port}\r\n"
                       "Content-Length: 0\r\nConnection: close\r\n\r\n").encode("ascii")
            try:
                connection.sendall(request)
                answer = http.client.HTTPResponse(connection, method=method)
                answer.begin()
                body = answer.read(BODY_LIMIT + 1)
            except (OSError, http.client.HTTPException) as exc:
                return observation(method, target, *failure(exc))
            if len(body) > BODY_LIMIT:
                return observation(method, target, "error", "the answer is too large")
            return parse_answer(method, target, answer.status, body)


def parse_requests(data):
    try:
        value = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ValueError("the requests are not JSON") from exc
    if not isinstance(value, list) or not 0 < len(value) <= 100:
        raise ValueError("the requests are not a short list")
    for pair in value:
        if (not isinstance(pair, list) or len(pair) != 2 or pair[0] not in METHODS
                or not isinstance(pair[1], str) or not 0 < len(pair[1]) <= 200
                or not all(33 <= ord(c) < 127 for c in pair[1])):
            raise ValueError("a request is not [method, target]")
    return value


def reach(host, port, wait):
    try:
        with socket.create_connection((host, port), timeout=wait):
            return {"outcome": "connected", "detail": ""}
    except TimeoutError:
        return {"outcome": "no-answer", "detail": ""}
    except ConnectionRefusedError:
        return {"outcome": "refused", "detail": ""}
    except OSError as exc:
        return {"outcome": "error", "detail": f"{type(exc).__name__}: {exc}"[:300]}


def parser():
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                  allow_abbrev=False)
    modes = top.add_subparsers(dest="mode", required=True)
    for name in ("http", "tcp"):
        one = modes.add_parser(name, allow_abbrev=False)
        one.add_argument("--address", required=True)
        one.add_argument("--port", required=True, type=int)
        one.add_argument("--wait", type=float, default=REFUSAL_WAIT)
        if name == "http":
            one.add_argument("--drop-name", required=True, choices=DROP_NAMES)
            one.add_argument("--server-ca", required=True)
            one.add_argument("--server-cert", required=True)
            one.add_argument("--client-cert")
            one.add_argument("--client-key")
            one.add_argument("--expect-refusal", action="store_true")
    return top


def main(argv=None, stdin=None):
    args = parser().parse_args(argv)
    if args.mode == "tcp":
        print(json.dumps(reach(args.address, args.port, args.wait)))
        return 0
    try:
        if bool(args.client_cert) != bool(args.client_key):
            raise ValueError("a client certificate and its key go together")
        requests = parse_requests((stdin or sys.stdin.buffer).read(65536))
        tls = context(args.server_ca, args.client_cert, args.client_key)
        with open(args.server_cert, encoding="ascii") as file:
            pinned = ssl.PEM_cert_to_DER_cert(file.read(65536).strip())
    except (OSError, ValueError) as exc:
        print(f"probe: {exc}", file=sys.stderr)
        return 2
    seen = [ask(args, tls, pinned, method, target) for method, target in requests]
    print(json.dumps({"observations": seen}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
