#!/usr/bin/env python3
"""Generate, and check, the golden vectors for the ten shared records.

    python3 -I tests/fixtures/vectors/generate.py           write the vector files
    python3 -I tests/fixtures/vectors/generate.py --check   fail if a file differs or a vector
                                                            does not verify as it says

The rules implemented here are those of docs/PROTOCOL.md. This file is a
second, independent reading of that document: implementations must agree
with the vectors it writes, byte for byte and error code for error code. If
this file and PROTOCOL.md disagree, PROTOCOL.md wins and this file is fixed.

Signatures use Ed25519 from the `cryptography` package and digests use
hashlib. Nothing cryptographic is implemented here.

Every key below is derived from a published string, so anyone can recreate
it. These are test keys for golden vectors only, never development or
production keys, and they are not secrets.
"""
import calendar
import hashlib
import json
import pathlib
import re
import struct
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature

HERE = pathlib.Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# Constants from docs/PROTOCOL.md

# The parser ceiling (PROTOCOL.md, "Parser ceiling and configured limit"). It is
# not the configured flow max_size, which is policy and is not checked here.
MAX_PACKAGE = 67108864
MAX_TIME = 253402300799  # 9999-12-31T23:59:59Z
MAX_UINT53 = 2**53 - 1
MAX_DEPTH = 8

T_AUTHORIZATION = 1
T_PROVENANCE = 2
T_MANIFEST = 3
T_PACKAGE = 4
T_SUBMISSION = 5
T_GATEWAY_RECEIPT = 6
T_COLLECTION_RECEIPT = 7
T_PROMOTION = 8
T_AUDIT_EVENT = 9
T_APPLIANCE = 10
T_SEALED = 11

MAX_SIZE = {
    T_AUTHORIZATION: 1024,
    T_PROVENANCE: 1024,
    T_MANIFEST: 1024,
    T_PACKAGE: MAX_PACKAGE,
    T_SUBMISSION: 1024,
    T_GATEWAY_RECEIPT: 1024,
    T_COLLECTION_RECEIPT: 1024,
    T_PROMOTION: 1024,
    T_AUDIT_EVENT: 1024,
    T_APPLIANCE: 65536,
    T_SEALED: MAX_PACKAGE,
}

ROUTES = ("HIGH", "LOW")
EVENTS = (
    "AUTHORIZATION_CREATED", "LABEL_PRINTED", "AUTHORIZATION_VALIDATED",
    "DATA_ASSOCIATED", "SOURCE_PROCESSING_COMPLETE", "PACKAGE_ENCRYPTED",
    "CDS_SUBMITTED", "LOCAL_TRANSMISSION_COMPLETE", "GATEWAY_RECEIVED",
    "CLOUD_RECEIVED", "CIPHERTEXT_INTEGRITY_VERIFIED", "LOW_PROMOTION_PENDING",
    "LOW_PROMOTION_VALIDATED", "HIGH_COLLECTION_VERIFIED", "ACCOUNTABILITY_COMPLETE",
    "AUTHORIZATION_EXPIRED", "AUTHORIZATION_REJECTED", "WRONG_ROUTE", "DUPLICATE",
    "INCOMPLETE", "QUARANTINED", "DELIVERY_PENDING", "PROMOTION_FAILED",
    "RECEIPT_INVALID", "TRANSFER_FAILED",
)
AUTHENTICATED_ONLY = ("HIGH_COLLECTION_VERIFIED", "ACCOUNTABILITY_COMPLETE")
ROLES = ("CONTROL", "SOURCE", "HIGH-GATEWAY", "LOW-GATEWAY", "HIGH-DROP", "LOW-DROP")
ENVIRONMENTS = ("development", "test", "production")
PURPOSE_ALG = {
    "authorization-signing": "ed25519",
    "manifest-signing": "ed25519",
    "receipt-signing-high": "ed25519",
    "receipt-signing-low": "ed25519",
    "promotion-signing": "ed25519",
    "recipient-high": "x25519",
    "recipient-low": "x25519",
}
OWN_PURPOSES = {
    "CONTROL": {"authorization-signing"},
    "SOURCE": {"manifest-signing"},
    "HIGH-GATEWAY": set(),
    "LOW-GATEWAY": set(),
    "HIGH-DROP": {"receipt-signing-high"},
    "LOW-DROP": {"receipt-signing-low", "promotion-signing"},
}
TRUSTED_PURPOSES = {
    "CONTROL": {"receipt-signing-high", "receipt-signing-low"},
    "SOURCE": {"authorization-signing", "recipient-high", "recipient-low"},
    "HIGH-GATEWAY": {"manifest-signing"},
    "LOW-GATEWAY": {"manifest-signing"},
    "HIGH-DROP": {"manifest-signing", "receipt-signing-low", "promotion-signing"},
    "LOW-DROP": {"manifest-signing"},
}
SIGNED = {
    T_AUTHORIZATION: ("authorization-signing",),
    T_MANIFEST: ("manifest-signing",),
    T_COLLECTION_RECEIPT: ("receipt-signing-high", "receipt-signing-low"),
    T_PROMOTION: ("promotion-signing",),
}

APPLIANCE_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
OPERATOR_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
REASON_RE = re.compile(r"[A-Z][A-Z0-9_]{0,47}")


class Reject(Exception):
    def __init__(self, code, why):
        super().__init__(f"{code}: {why}")
        self.code = code
        self.why = why


# --------------------------------------------------------------------------
# CBOR, deterministic profile (PROTOCOL.md, "Canonical encoding")


class Tag:
    def __init__(self, number, value):
        self.number, self.value = number, value

    def __eq__(self, other):
        return isinstance(other, Tag) and (self.number, self.value) == (other.number, other.value)


class Raw:
    """Bytes spliced verbatim into an encoding. Used only to build invalid vectors."""

    def __init__(self, data):
        self.data = data


class Forbidden:
    """A decoded item outside the profile (float, simple value, bad key)."""

    def __init__(self, what):
        self.what = what


class NotInProfile(Exception):
    pass


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise NotInProfile("integer too large")


def enc(v):
    if isinstance(v, Raw):
        return v.data
    if isinstance(v, bool) or v is None or isinstance(v, (float, Forbidden)):
        raise NotInProfile(f"{type(v).__name__} is not in the profile")
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag):
        if v.number != 18:
            raise NotInProfile(f"tag {v.number} is not in the profile")
        return head(6, v.number) + enc(v.value)
    raise TypeError(type(v))


class Decoder:
    def __init__(self, data):
        self.d, self.i, self.noncanonical = data, 0, False

    def take(self, n):
        if self.i + n > len(self.d):
            raise Reject("MALFORMED", "truncated")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def arg(self, ai):
        if ai < 24:
            return ai
        if ai in (24, 25, 26, 27):
            return int.from_bytes(self.take(1 << (ai - 24)), "big")
        raise Reject("MALFORMED", f"reserved additional information {ai}")

    def item(self, depth):
        """Decode one item. depth is the number of arrays, maps and tags around it."""
        ib = self.take(1)[0]
        major, ai = ib >> 5, ib & 31
        if ib == 0xFF:
            raise Reject("MALFORMED", "unexpected break")
        if major in (4, 5, 6) and depth >= MAX_DEPTH:
            raise Reject("MALFORMED", f"more than {MAX_DEPTH} levels of arrays, maps and tags")
        if major == 7:
            if ai == 24:
                if self.take(1)[0] < 32:
                    raise Reject("MALFORMED", "simple value encoded in two bytes")
            elif ai in (25, 26, 27):
                self.take(1 << (ai - 24))
            elif ai >= 28:
                raise Reject("MALFORMED", f"reserved additional information {ai}")
            self.noncanonical = True
            return Forbidden("simple or float")
        if ai == 31:
            if major in (0, 1, 6):
                raise Reject("MALFORMED", "indefinite length on a type that has none")
            self.noncanonical = True
            return self.indefinite(major, depth)
        n = self.arg(ai)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return self.take(n)
        if major == 3:
            return self.text(self.take(n))
        if major == 4:
            return [self.item(depth + 1) for _ in range(n)]
        if major == 5:
            return self.mapping(n, depth)
        if n != 18:
            self.noncanonical = True
        return Tag(n, self.item(depth + 1))

    def text(self, b):
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            raise Reject("MALFORMED", "text string is not UTF-8") from None

    def mapping(self, n, depth):
        out = {}
        for _ in range(n):
            self.put(out, self.item(depth + 1), self.item(depth + 1))
        return out

    def put(self, out, k, v):
        if not isinstance(k, (int, str)):
            self.noncanonical = True
            k = Forbidden(f"map key of type {type(k).__name__}")
        if k in out:
            self.noncanonical = True
        out[k] = v

    def indefinite(self, major, depth):
        if major in (2, 3):
            parts = []
            while self.peek() != 0xFF:
                ib = self.take(1)[0]
                if ib >> 5 != major or ib & 31 == 31:
                    raise Reject("MALFORMED", "bad chunk in indefinite string")
                chunk = self.take(self.arg(ib & 31))
                if major == 3:
                    # Each chunk must be valid UTF-8 on its own (RFC 8949
                    # section 3.2.3): a character split across chunks is malformed.
                    self.text(chunk)
                parts.append(chunk)
            self.take(1)
            b = b"".join(parts)
            return b if major == 2 else self.text(b)
        if major == 4:
            out = []
            while self.peek() != 0xFF:
                out.append(self.item(depth + 1))
            self.take(1)
            return out
        out = {}
        while self.peek() != 0xFF:
            k = self.item(depth + 1)
            if self.peek() == 0xFF:
                raise Reject("MALFORMED", "odd number of items in indefinite map")
            self.put(out, k, self.item(depth + 1))
        self.take(1)
        return out

    def peek(self):
        if self.i >= len(self.d):
            raise Reject("MALFORMED", "truncated")
        return self.d[self.i]


def decode(data, limit):
    """Steps 1 to 3 of PROTOCOL.md's verification order."""
    if len(data) > limit:
        raise Reject("TOO_LARGE", f"{len(data)} bytes, limit {limit}")
    dec = Decoder(data)
    value = dec.item(0)
    if dec.i != len(data):
        raise Reject("MALFORMED", "trailing bytes")
    if dec.noncanonical:
        raise Reject("NON_CANONICAL", "item outside the deterministic profile")
    try:
        again = enc(value)
    except NotInProfile as e:
        raise Reject("NON_CANONICAL", str(e)) from None
    if again != data:
        raise Reject("NON_CANONICAL", "not the deterministic encoding")
    return value


# --------------------------------------------------------------------------
# Field checks


def bad(why):
    raise Reject("BAD_VALUE", why)


def is_uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def uint(lo, hi):
    def check(v, ctx):
        if not is_uint(v) or not lo <= v <= hi:
            bad(f"must be an unsigned integer from {lo} to {hi}")
    return check


def time_(v, ctx):
    uint(0, MAX_TIME)(v, ctx)


def uuid7(v, ctx):
    if not isinstance(v, bytes) or len(v) != 16:
        bad("must be a 16-byte UUID")
    if v[6] >> 4 != 7 or v[8] >> 6 != 2:
        bad("must be a UUIDv7 with the RFC 9562 variant")


def bstr(n):
    def check(v, ctx):
        if not isinstance(v, bytes) or len(v) != n:
            bad(f"must be a {n}-byte string")
    return check


digest = bstr(32)
kid = bstr(16)


def bytes_(lo, hi):
    def check(v, ctx):
        if not isinstance(v, bytes) or not lo <= len(v) <= hi:
            bad(f"must be a byte string of {lo} to {hi} bytes")
    return check


def pattern(rx):
    def check(v, ctx):
        if not isinstance(v, str) or not rx.fullmatch(v) or not v.isascii():
            bad(f"must match {rx.pattern}")
    return check


appliance_id = pattern(APPLIANCE_RE)
operator_id = pattern(OPERATOR_RE)
reason_code = pattern(REASON_RE)


def text(maxlen):
    def check(v, ctx):
        if not isinstance(v, str):
            bad("must be a text string")
        n = len(v.encode("utf-8"))
        if not 1 <= n <= maxlen:
            bad(f"must be 1 to {maxlen} bytes")
        for ch in v:
            if ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F:
                bad("must not contain control characters")
    return check


def enum(*values):
    def check(v, ctx):
        if not isinstance(v, str) or v not in values:
            bad(f"must be one of {', '.join(values)}")
    return check


route = enum(*ROUTES)


def check_fields(m, spec):
    """UNKNOWN_FIELD, then MISSING_FIELD, then BAD_VALUE in ascending key order."""
    for k in m:
        if not isinstance(k, int) or k not in spec:
            raise Reject("UNKNOWN_FIELD", f"key {k!r}")
    for k, (name, _, required) in spec.items():
        if required and k not in m:
            raise Reject("MISSING_FIELD", f"{name} (key {k})")


def check_values(m, spec, ctx):
    for k in sorted(spec):
        if k in m:
            spec[k][1](m[k], ctx)


def record(rtype, spec, rules=None):
    """A record: map, key 0 type, key 1 version 1, then the fields."""
    def check(v, ctx):
        if not isinstance(v, dict) or v.get(0) != rtype or not is_uint(v.get(0)):
            raise Reject("WRONG_RECORD", f"expected record type {rtype}")
        if v.get(1) != 1 or not is_uint(v.get(1)):
            raise Reject("UNSUPPORTED_VERSION", f"schema_version {v.get(1)!r}")
        full = {0: ("record_type", None, True), 1: ("schema_version", None, True)}
        full.update(spec)
        check_fields(v, full)
        check_values(v, spec, ctx)
        if rules:
            rules(v, ctx)
    return check


def entry(spec, rules=None):
    """A sub-map without type or version (key and trust entries)."""
    def check(v, ctx):
        if not isinstance(v, dict):
            bad("must be a map")
        check_fields(v, spec)
        check_values(v, spec, ctx)
        if rules:
            rules(v, ctx)
    return check


def array(item, lo, hi):
    def check(v, ctx):
        if not isinstance(v, list) or not lo <= len(v) <= hi:
            bad(f"must be an array of {lo} to {hi} items")
        for x in v:
            item(x, ctx)
    return check


def inconsistent(cond, why):
    if cond:
        raise Reject("INCONSISTENT", why)


def req(name, check):
    return (name, check, True)


def opt(name, check):
    return (name, check, False)


# --------------------------------------------------------------------------
# The records


PROVENANCE = record(T_PROVENANCE, {
    2: req("who", text(128)),
    3: req("what", text(128)),
    4: req("when", time_),
    5: req("where", text(128)),
    6: req("why", text(128)),
})


def authorization_rules(m, ctx):
    inconsistent(m[5] <= m[4], "expires_at must be after issued_at")


AUTHORIZATION = record(T_AUTHORIZATION, {
    2: req("transfer_id", uuid7),
    3: req("issuer", appliance_id),
    4: req("issued_at", time_),
    5: req("expires_at", time_),
    6: req("route", route),
    7: req("provenance", PROVENANCE),
    8: opt("operator", operator_id),
}, authorization_rules)


def recipients(v, ctx):
    if not isinstance(v, list) or not 1 <= len(v) <= 2:
        bad("must be an array of 1 or 2 routes")
    for x in v:
        route(x, ctx)
    if v not in (["HIGH"], ["LOW"], ["HIGH", "LOW"]):
        bad("must be [HIGH], [LOW] or [HIGH, LOW], in that order")


def manifest_rules(m, ctx):
    inconsistent(m[4] not in m[9], "recipients must include the route")
    inconsistent(m[4] == "HIGH" and m[9] != ["HIGH"], "a HIGH transfer is encrypted to HIGH only")


MANIFEST = record(T_MANIFEST, {
    2: req("transfer_id", uuid7),
    3: req("source", appliance_id),
    4: req("route", route),
    5: req("authorization_digest", digest),
    6: req("processed_at", time_),
    7: req("ciphertext_digest", digest),
    8: req("ciphertext_size", uint(1, MAX_PACKAGE)),
    9: req("recipients", recipients),
}, manifest_rules)


def signed(rtype):
    """A field holding a COSE_Sign1 envelope of record rtype, verified in place."""
    def check(v, ctx):
        ctx.setdefault("payloads", {})[rtype] = verify_envelope(enc(v), rtype, ctx["trust"], decoded=v)
    return check


def package_rules(m, ctx):
    man = ctx["payloads"][T_MANIFEST]
    inconsistent(len(m[3]) != man[8], "ciphertext length differs from ciphertext_size")
    inconsistent(hashlib.sha256(m[3]).digest() != man[7], "ciphertext digest differs from the manifest")


PACKAGE = record(T_PACKAGE, {
    2: req("manifest", signed(T_MANIFEST)),
    3: req("ciphertext", bytes_(1, MAX_PACKAGE)),
}, package_rules)


def sealed_rules(m, ctx):
    inconsistent(hashlib.sha256(m[4]).digest() != m[3], "content digest differs from content")


SEALED = record(T_SEALED, {
    2: req("authorization", signed(T_AUTHORIZATION)),
    3: req("content_digest", digest),
    4: req("content", bytes_(1, MAX_PACKAGE)),
}, sealed_rules)


def submission_rules(m, ctx):
    inconsistent(m[5] != {"HIGH": "route-high", "LOW": "route-low"}[m[4]], "flow does not match route")
    inconsistent(11 in m and m[10] != "TRANSFER_FAILED", "reason is only for TRANSFER_FAILED")


SUBMISSION = record(T_SUBMISSION, {
    2: req("transfer_id", uuid7),
    3: req("source", appliance_id),
    4: req("route", route),
    5: req("flow", enum("route-high", "route-low")),
    6: req("package_digest", digest),
    7: req("package_size", uint(1, MAX_PACKAGE)),
    8: req("submitted_at", time_),
    9: req("attempt", uint(1, 16)),
    10: req("status", enum("CDS_SUBMITTED", "TRANSFER_FAILED")),
    11: opt("reason", reason_code),
}, submission_rules)


def gateway_rules(m, ctx):
    inconsistent(m[8] != "QUARANTINED" and 9 not in m, "manifest_digest is required unless QUARANTINED")
    inconsistent(10 in m and m[8] not in ("WRONG_ROUTE", "QUARANTINED"),
                 "reason is only for WRONG_ROUTE and QUARANTINED")


GATEWAY_RECEIPT = record(T_GATEWAY_RECEIPT, {
    2: req("transfer_id", uuid7),
    3: req("gateway", appliance_id),
    4: req("route", route),
    5: req("package_digest", digest),
    6: req("package_size", uint(1, MAX_PACKAGE)),
    7: req("received_at", time_),
    8: req("outcome", enum("GATEWAY_RECEIVED", "WRONG_ROUTE", "DUPLICATE", "QUARANTINED")),
    9: opt("manifest_digest", digest),
    10: opt("reason", reason_code),
}, gateway_rules)


def collection_rules(m, ctx):
    collection, ingest, original = m[4], m[5], m[6]
    inconsistent(collection == "LOW" and ingest != "DIRECT", "LOW collects only directly")
    inconsistent(ingest == "DIRECT" and original != collection, "a direct collection has its own route")
    inconsistent(ingest == "PROMOTED" and original != "LOW", "only LOW transfers are promoted")
    inconsistent((12 in m) != (ingest == "PROMOTED"), "promotion_digest is present exactly when PROMOTED")
    inconsistent(13 in m and m[11] != "QUARANTINED", "reason is only for QUARANTINED")


COLLECTION_RECEIPT = record(T_COLLECTION_RECEIPT, {
    2: req("transfer_id", uuid7),
    3: req("receiver", appliance_id),
    4: req("collection", route),
    5: req("ingest", enum("DIRECT", "PROMOTED")),
    6: req("original_route", route),
    7: req("authorization_digest", digest),
    8: req("manifest_digest", digest),
    9: req("ciphertext_digest", digest),
    10: req("received_at", time_),
    11: req("outcome", enum("COLLECTED", "DUPLICATE", "QUARANTINED")),
    12: opt("promotion_digest", digest),
    13: opt("reason", reason_code),
}, collection_rules)


def promotion_rules(m, ctx):
    inconsistent(m[3] == m[4], "promoter and destination must differ")
    inconsistent(m[5] == "MANUAL" and 10 not in m, "MANUAL promotion names its approver")
    inconsistent(m[5] == "AUTOMATIC" and 10 in m, "AUTOMATIC promotion has no approver")


PROMOTION = record(T_PROMOTION, {
    2: req("transfer_id", uuid7),
    3: req("promoter", appliance_id),
    4: req("destination", appliance_id),
    5: req("mode", enum("AUTOMATIC", "MANUAL", "SELECTIVE")),
    6: req("promoted_at", time_),
    7: req("authorization_digest", digest),
    8: req("manifest_digest", digest),
    9: req("low_receipt_digest", digest),
    10: opt("approver", operator_id),
}, promotion_rules)


def audit_rules(m, ctx):
    authenticated = m[7] == "AUTHENTICATED"
    inconsistent((9 in m) != authenticated, "evidence_digest is present exactly when AUTHENTICATED")
    inconsistent(authenticated and 8 not in m, "an AUTHENTICATED event names its transfer")
    inconsistent(m[6] in AUTHENTICATED_ONLY and not authenticated, f"{m[6]} must be AUTHENTICATED")


AUDIT_EVENT = record(T_AUDIT_EVENT, {
    2: req("event_id", uuid7),
    3: req("appliance", appliance_id),
    4: req("sequence", uint(0, MAX_UINT53)),
    5: req("occurred_at", time_),
    6: req("event", enum(*EVENTS)),
    7: req("evidence", enum("LOCAL", "AUTHENTICATED")),
    8: opt("transfer_id", uuid7),
    9: opt("evidence_digest", digest),
    10: opt("reason", reason_code),
}, audit_rules)


def key_rules(purpose_key, alg_key, kid_key, pk_key):
    def rules(m, ctx):
        inconsistent(PURPOSE_ALG[m[purpose_key]] != m[alg_key], "algorithm does not match purpose")
        inconsistent(key_id(m[pk_key]) != m[kid_key], "kid is not derived from the public key")
    return rules


purpose = enum(*PURPOSE_ALG)
alg = enum("ed25519", "x25519")

KEY_ENTRY = entry({
    1: req("purpose", purpose),
    2: req("alg", alg),
    3: req("kid", kid),
    4: req("public_key", bstr(32)),
}, key_rules(1, 2, 3, 4))

TRUST_ENTRY = entry({
    1: req("appliance_id", appliance_id),
    2: req("purpose", purpose),
    3: req("alg", alg),
    4: req("kid", kid),
    5: req("public_key", bstr(32)),
}, key_rules(2, 3, 4, 5))


def appliance_rules(m, ctx):
    role = m[3]
    for e in m[6]:
        inconsistent(e[1] not in OWN_PURPOSES[role], f"a {role} holds no {e[1]} key")
    for e in m[7]:
        inconsistent(e[2] not in TRUSTED_PURPOSES[role], f"a {role} trusts no {e[2]} key")
    inconsistent(len({(e[1], e[3]) for e in m[6]}) != len(m[6]), "duplicate own key")
    inconsistent(len({(e[2], e[4]) for e in m[7]}) != len(m[7]), "duplicate trusted key")


APPLIANCE = record(T_APPLIANCE, {
    2: req("appliance_id", appliance_id),
    3: req("role", enum(*ROLES)),
    4: req("environment", enum(*ENVIRONMENTS)),
    5: req("max_package_size", uint(1, MAX_PACKAGE)),
    6: req("keys", array(KEY_ENTRY, 0, 16)),
    7: req("trusted", array(TRUST_ENTRY, 0, 64)),
    8: req("issued_at", time_),
}, appliance_rules)

RECORDS = {
    T_AUTHORIZATION: AUTHORIZATION,
    T_PROVENANCE: PROVENANCE,
    T_MANIFEST: MANIFEST,
    T_PACKAGE: PACKAGE,
    T_SUBMISSION: SUBMISSION,
    T_GATEWAY_RECEIPT: GATEWAY_RECEIPT,
    T_COLLECTION_RECEIPT: COLLECTION_RECEIPT,
    T_PROMOTION: PROMOTION,
    T_AUDIT_EVENT: AUDIT_EVENT,
    T_APPLIANCE: APPLIANCE,
    T_SEALED: SEALED,
}

# --------------------------------------------------------------------------
# COSE_Sign1 profile (PROTOCOL.md, "Signed records")


def key_id(public_key):
    return hashlib.sha256(public_key).digest()[:16]


def sig_structure(protected, payload):
    return enc(["Signature1", protected, b"", payload])


def protected_header(k):
    return enc({1: -8, 4: k})


def verify_envelope(data, rtype, trust, decoded=None):
    """Verify a signed record and return its payload map. Steps 1 to 11."""
    v = decoded if decoded is not None else decode(data, MAX_SIZE[rtype])
    if len(data) > MAX_SIZE[rtype]:
        raise Reject("TOO_LARGE", f"{len(data)} bytes, limit {MAX_SIZE[rtype]}")
    if not (isinstance(v, Tag) and v.number == 18 and isinstance(v.value, list) and len(v.value) == 4):
        raise Reject("ENVELOPE", "not a tagged COSE_Sign1 array of four items")
    prot, unprot, payload, sig = v.value
    if not (isinstance(prot, bytes) and isinstance(payload, bytes) and isinstance(sig, bytes)):
        raise Reject("ENVELOPE", "protected, payload and signature must be byte strings")
    if unprot != {}:
        raise Reject("ENVELOPE", "unprotected header must be an empty map")
    if len(sig) != 64:
        raise Reject("ENVELOPE", "signature must be 64 bytes")
    try:
        hdr = decode(prot, 64)
    except Reject as e:
        raise Reject("ENVELOPE", f"protected header: {e.why}") from None
    if not (isinstance(hdr, dict) and set(hdr) == {1, 4} and hdr[1] == -8
            and isinstance(hdr[4], bytes) and len(hdr[4]) == 16):
        raise Reject("ENVELOPE", "protected header must be exactly {1: -8, 4: kid}")
    found = [t for t in trust if t["kid"] == hdr[4] and t["purpose"] in SIGNED[rtype]]
    if not found:
        raise Reject("UNTRUSTED_KEY", "kid is not trusted for this record")
    key = found[0]
    try:
        Ed25519PublicKey.from_public_bytes(key["public_key"]).verify(sig, sig_structure(prot, payload))
    except InvalidSignature:
        raise Reject("BAD_SIGNATURE", "signature does not verify") from None
    m = decode(payload, MAX_SIZE[rtype])
    RECORDS[rtype](m, {"trust": trust})
    if m[3] != key["appliance_id"]:
        raise Reject("ISSUER_MISMATCH", f"key belongs to {key['appliance_id']}, record names {m[3]}")
    if rtype == T_COLLECTION_RECEIPT and key["purpose"] != "receipt-signing-" + m[4].lower():
        raise Reject("ISSUER_MISMATCH", f"a {key['purpose']} key cannot sign a {m[4]} receipt")
    return m


def verify(data, rtype, trust):
    if rtype in SIGNED:
        return verify_envelope(data, rtype, trust)
    m = decode(data, MAX_SIZE[rtype])
    RECORDS[rtype](m, {"trust": trust})
    return m


# --------------------------------------------------------------------------
# Promotion bundle (PROTOCOL.md, "8a. Promotion bundle checks")


def mismatch(cond, why):
    if cond:
        raise Reject("BUNDLE_MISMATCH", why)


def verify_bundle(package, low_receipt, promotion, local_id, trust):
    """Steps P1 to P9. Returns the three verified maps."""
    ctx = {"trust": trust}
    pkg = decode(package, MAX_SIZE[T_PACKAGE])
    PACKAGE(pkg, ctx)                                                     # P1
    man = ctx["payloads"][T_MANIFEST]
    manifest_digest = sha(enc(pkg[2]))
    rc = verify(low_receipt, T_COLLECTION_RECEIPT, trust)                 # P2
    pr = verify(promotion, T_PROMOTION, trust)                            # P3
    mismatch(man[4] != "LOW", "the manifest's route is not LOW")          # P4
    mismatch(rc[4] != "LOW", "the receipt is not a LOW collection")       # P5
    mismatch(pr[4] != local_id, "the promotion is addressed to another appliance")  # P6
    mismatch(not man[2] == rc[2] == pr[2], "transfer ids differ")         # P7
    mismatch(pr[3] != rc[3], "the promoter is not the LOW receiver")
    mismatch(rc[8] != manifest_digest, "receipt manifest_digest differs")  # P8
    mismatch(rc[7] != man[5], "receipt authorization_digest differs")
    mismatch(rc[9] != man[7], "receipt ciphertext_digest differs")
    mismatch(pr[8] != manifest_digest, "promotion manifest_digest differs")
    mismatch(pr[7] != man[5], "promotion authorization_digest differs")
    mismatch(pr[9] != sha(low_receipt), "promotion low_receipt_digest differs")
    if rc[11] == "QUARANTINED":                                           # P9
        raise Reject("NOT_ELIGIBLE", "the LOW collection was quarantined")
    return pkg, rc, pr


# --------------------------------------------------------------------------
# CDDL (RFC 8610), the subset schemas/ uses. --check validates every valid
# vector against its schema with this, so a schema that no longer admits a
# valid vector fails the check. Anything outside the subset is an error, never
# a silent match.

CDDL_DIR = HERE.parent.parent.parent / "schemas"

# Each schema file is read with common.cddl and the files it names.
CDDL_FILES = {
    "authorization": ["provenance"],
    "provenance": [],
    "manifest": [],
    "package": ["manifest"],
    "sealed": ["authorization", "provenance"],
    "submission": [],
    "gateway-receipt": [],
    "collection-receipt": [],
    "promotion": [],
    "audit-event": [],
    "appliance": [],
}

# The rule a vector file's bytes must match.
CDDL_ROOT = {
    "authorization": "signed-authorization",
    "manifest": "signed-manifest",
    "collection-receipt": "signed-collection-receipt",
    "promotion": "signed-promotion",
}

CDDL_TOKEN = re.compile(r"""
    (?P<space>\s+|;[^\n]*)
  | (?P<tag>\#6\.\d+)
  | (?P<ctl>\.(?:size|regexp|cbor)\b)
  | (?P<range>\.\.\.?)
  | (?P<arrow>=>)
  | (?P<int>-?\d+)
  | (?P<text>"(?:[^"\\]|\\.)*")
  | (?P<name>[A-Za-z_][A-Za-z0-9_-]*)
  | (?P<punct>[=/,:?*{}\[\]()<>])
""", re.X)


class CddlError(Exception):
    pass


def cddl_tokens(src):
    out, i = [], 0
    while i < len(src):
        m = CDDL_TOKEN.match(src, i)
        if not m:
            raise CddlError(f"unsupported CDDL at {src[i:i + 20]!r}")
        i = m.end()
        if m.lastgroup != "space":
            out.append((m.lastgroup, m.group()))
    return out


class CddlParser:
    def __init__(self, tokens):
        self.t, self.i = tokens, 0

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else (None, None)

    def eat(self, value=None, kind=None):
        tk = self.peek()
        if (value is not None and tk[1] != value) or (kind is not None and tk[0] != kind):
            raise CddlError(f"expected {value or kind}, found {tk[1]!r}")
        self.i += 1
        return tk[1]

    def rules(self):
        out = {}
        while self.peek()[0] is not None:
            name = self.eat(kind="name")
            params = []
            if self.peek()[1] == "<":
                self.eat("<")
                params.append(self.eat(kind="name"))
                while self.peek()[1] == ",":
                    self.eat(",")
                    params.append(self.eat(kind="name"))
                self.eat(">")
            self.eat("=")
            if name in out:
                raise CddlError(f"rule {name} defined twice")
            out[name] = (params, self.type_())
        return out

    def type_(self):
        alts = [self.type1()]
        while self.peek()[1] == "/":
            self.eat("/")
            alts.append(self.type1())
        return alts[0] if len(alts) == 1 else ("choice", alts)

    def type1(self):
        t = self.type2()
        kind, value = self.peek()
        if kind == "range":
            if value != "..":
                raise CddlError("exclusive ranges are not in the subset")
            self.eat()
            return ("range", t, self.type2())
        if kind == "ctl":
            self.eat()
            return (value[1:], t, self.type2())
        return t

    def type2(self):
        kind, value = self.peek()
        if kind == "int":
            self.eat()
            return ("int", int(value))
        if kind == "text":
            self.eat()
            return ("text", json.loads(value))
        if kind == "tag":
            self.eat()
            self.eat("(")
            inner = self.type_()
            self.eat(")")
            return ("tag", int(value[3:]), inner)
        if value == "(":
            self.eat("(")
            inner = self.type_()
            self.eat(")")
            return inner
        if value in ("{", "["):
            self.eat()
            members = self.group("}" if value == "{" else "]")
            return ("map" if value == "{" else "array", members)
        if kind == "name":
            self.eat()
            args = []
            if self.peek()[1] == "<":
                self.eat("<")
                args.append(self.type1())
                while self.peek()[1] == ",":
                    self.eat(",")
                    args.append(self.type1())
                self.eat(">")
            return ("name", value, args)
        raise CddlError(f"unsupported CDDL type at {value!r}")

    def group(self, close):
        members = []
        while self.peek()[1] != close:
            lo, hi = 1, 1
            if self.peek()[1] == "?":
                self.eat("?")
                lo, hi = 0, 1
            elif self.peek()[0] == "int" and self.peek(1)[1] == "*":
                lo = int(self.eat())
                self.eat("*")
                hi = int(self.eat()) if self.peek()[0] == "int" else None
            elif self.peek()[1] == "*":
                self.eat("*")
                lo, hi = 0, int(self.eat()) if self.peek()[0] == "int" else None
            key = None
            if self.peek()[0] == "name" and self.peek(1)[1] == ":":
                self.eat()
                self.eat(":")
            else:
                first = self.type1()
                if self.peek()[0] == "arrow":
                    self.eat()
                    key = first
                    first = None
                if first is not None:
                    members.append((lo, hi, key, first))
                    if self.peek()[1] == ",":
                        self.eat(",")
                    continue
            members.append((lo, hi, key, self.type_()))
            if self.peek()[1] == ",":
                self.eat(",")
        self.eat(close)
        return members


def load_schema(name):
    rules = {}
    for f in ["common", name] + CDDL_FILES[name]:
        parsed = CddlParser(cddl_tokens((CDDL_DIR / f"{f}.cddl").read_text())).rules()
        for k in parsed:
            if k in rules:
                raise CddlError(f"rule {k} defined in two files read with {name}.cddl")
        rules.update(parsed)
    return rules


class Schema:
    PRELUDE = ("bstr", "tstr", "uint", "nint", "int", "any")

    def __init__(self, name, rules=None):
        self.name = name
        self.rules = load_schema(name) if rules is None else rules
        self.check()

    # Static checks, independent of any vector: match() stops at the first
    # choice alternative that fits, so an error in a later alternative would
    # otherwise never be seen.

    # A rule's body is checked twice when it is generic: once on its own, with
    # every formal parameter unbound (env value None), and once for each
    # instantiation, with the actual arguments bound. The second pass catches
    # an argument that is ill-typed where the body uses it, such as a text
    # type passed as a .size bound.

    def check(self):
        self.instantiating = []
        for rule, (params, body) in self.rules.items():
            self.check_type(body, {p: None for p in params}, rule)

    def check_resolve(self, t, env):
        """Like resolve(), but stops at an unbound formal parameter."""
        return self.follow(t, env, stop_unbound=True)

    @classmethod
    def substitute(cls, t, env):
        """t with every bound parameter replaced by its argument, as a string.

        Each lookup moves to an older environment, so this terminates."""
        def walk(t, env):
            if isinstance(t, tuple) and t and t[0] == "name":
                if t[1] in env and env[t[1]] is not None:
                    return walk(*env[t[1]])
                return ("name", t[1], tuple(walk(a, env) for a in t[2]))
            if isinstance(t, (tuple, list)):
                return tuple(walk(x, env) for x in t)
            return t
        return repr(walk(t, env))

    def follow(self, t, env, stop_unbound=False):
        """Follow plain names (and generic parameters) to a type.

        Fails on a cycle instead of looping. Resolution is deterministic, so
        meeting the same instantiation twice (same rule, same substituted
        arguments) is a cycle. A rule met twice with no parameter lookup in
        between is one too, since the chain of rule heads repeats whatever
        the arguments are; this catches a generic cycle whose arguments grow,
        such as g<x> = g<[x]>."""
        seen = set()
        chain = []
        run = set()
        while t[0] == "name" and t[1] not in self.PRELUDE:
            if t[1] in env:
                if env[t[1]] is None and stop_unbound:
                    return t, env
                t, env = env[t[1]]
                run = set()
                continue
            if t[1] not in self.rules:
                raise CddlError(f"{self.name}.cddl: undefined rule {t[1]}")
            params, body = self.rules[t[1]]
            if len(params) != len(t[2]):
                raise CddlError(f"{self.name}.cddl: {t[1]} takes {len(params)} arguments")
            key = (t[1], self.substitute(("array", t[2]), env))
            chain.append(t[1])
            if key in seen or t[1] in run:
                raise CddlError(f"{self.name}.cddl: cyclic rule reference: {' -> '.join(chain)}")
            seen.add(key)
            run.add(t[1])
            env = {p: (a, env) for p, a in zip(params, t[2])}
            t = body
        return t, env

    @staticmethod
    def unbound(t, env):
        return t[0] == "name" and t[1] in env and env[t[1]] is None

    def check_name(self, t, env, where):
        name, args = t[1], t[2]
        for a in args:
            self.check_type(a, env, where)
        if name in env or name in self.PRELUDE:
            if args:
                raise CddlError(f"{self.name}.cddl: {where}: {name} takes no arguments")
            return
        if name not in self.rules:
            raise CddlError(f"{self.name}.cddl: {where}: undefined rule {name}")
        params, body = self.rules[name]
        if len(params) != len(args):
            raise CddlError(f"{self.name}.cddl: {where}: {name} takes {len(params)} arguments")
        if args and name not in self.instantiating:
            self.instantiating.append(name)
            try:
                self.check_type(body, {p: (a, env) for p, a in zip(params, args)}, f"{where}: {name}<...>")
            finally:
                self.instantiating.pop()

    def check_bound(self, t, env, where):
        """A range bound or size: an integer, or a rule that resolves to one."""
        self.check_type(t, env, where)
        t, env = self.check_resolve(t, env)
        if self.unbound(t, env):
            return
        if t[0] != "int":
            raise CddlError(f"{self.name}.cddl: {where}: a range bound or size must be an integer")

    def check_type(self, t, env, where):
        kind = t[0]
        if kind == "name":
            self.check_name(t, env, where)
        elif kind in ("int", "text"):
            pass
        elif kind == "choice":
            for a in t[1]:
                self.check_type(a, env, where)
        elif kind == "range":
            self.check_bound(t[1], env, where)
            self.check_bound(t[2], env, where)
        elif kind == "size":
            self.check_type(t[1], env, where)
            self.check_type(t[2], env, where)
            bound, benv = self.check_resolve(t[2], env)
            if self.unbound(bound, benv):
                return
            if bound[0] == "range":
                self.check_bound(bound[1], benv, where)
                self.check_bound(bound[2], benv, where)
            else:
                self.check_bound(bound, benv, where)
        elif kind == "regexp":
            self.check_type(t[1], env, where)
            self.check_type(t[2], env, where)
            rx, renv = self.check_resolve(t[2], env)
            if self.unbound(rx, renv):
                return
            if rx[0] != "text":
                raise CddlError(f"{self.name}.cddl: {where}: .regexp needs a text pattern")
            try:
                re.compile(rx[1])
            except re.error as e:
                raise CddlError(f"{self.name}.cddl: {where}: bad .regexp pattern: {e}") from None
        elif kind == "cbor":
            self.check_type(t[1], env, where)
            self.check_type(t[2], env, where)
        elif kind == "tag":
            self.check_type(t[2], env, where)
        elif kind in ("map", "array"):
            for _lo, _hi, key, value in t[1]:
                if kind == "map" and key is None:
                    raise CddlError(f"{self.name}.cddl: {where}: map member without a key")
                if kind == "array" and key is not None:
                    raise CddlError(f"{self.name}.cddl: {where}: array member with a key")
                if key is not None:
                    self.check_type(key, env, where)
                self.check_type(value, env, where)
        else:
            raise CddlError(f"{self.name}.cddl: {where}: unsupported construct {kind}")

    def resolve(self, t, env):
        """Follow plain names (and generic parameters) to a type."""
        return self.follow(t, env)

    def literal(self, t, env):
        t, _ = self.resolve(t, env)
        if t[0] != "int":
            raise CddlError(f"{self.name}.cddl: a range bound or size must be an integer")
        return t[1]

    def match(self, t, v, env=None):
        env = env or {}
        t, env = self.resolve(t, env)
        kind = t[0]
        if kind == "name":
            return {
                "bstr": lambda: isinstance(v, bytes),
                "tstr": lambda: isinstance(v, str),
                "uint": lambda: is_uint(v),
                "nint": lambda: isinstance(v, int) and not isinstance(v, bool) and v < 0,
                "int": lambda: isinstance(v, int) and not isinstance(v, bool),
                "any": lambda: True,
            }[t[1]]()
        if kind == "int":
            return isinstance(v, int) and not isinstance(v, bool) and v == t[1]
        if kind == "text":
            return isinstance(v, str) and v == t[1]
        if kind == "choice":
            return any(self.match(a, v, env) for a in t[1])
        if kind == "range":
            lo, hi = self.literal(t[1], env), self.literal(t[2], env)
            return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi
        if kind == "size":
            if not self.match(t[1], v, env) or not isinstance(v, (bytes, str)):
                return False
            n = len(v) if isinstance(v, bytes) else len(v.encode("utf-8"))
            bound, benv = self.resolve(t[2], env)
            if bound[0] == "range":
                return self.literal(bound[1], benv) <= n <= self.literal(bound[2], benv)
            return n == self.literal(bound, benv)
        if kind == "regexp":
            rx, _ = self.resolve(t[2], env)
            if rx[0] != "text":
                raise CddlError(f"{self.name}.cddl: .regexp needs a text pattern")
            return self.match(t[1], v, env) and isinstance(v, str) and re.fullmatch(rx[1], v) is not None
        if kind == "cbor":
            if not self.match(t[1], v, env) or not isinstance(v, bytes):
                return False
            try:
                inner = decode(v, len(v))
            except Reject:
                return False
            return self.match(t[2], inner, env)
        if kind == "tag":
            return isinstance(v, Tag) and v.number == t[1] and self.match(t[2], v.value, env)
        if kind == "map":
            return isinstance(v, dict) and self.match_map(t[1], v, env)
        if kind == "array":
            return isinstance(v, list) and self.match_array(t[1], list(v), env)
        raise CddlError(f"{self.name}.cddl: unsupported construct {kind}")

    def match_map(self, members, v, env):
        left = dict(v)
        for lo, hi, key, value in members:
            if key is None:
                raise CddlError(f"{self.name}.cddl: map member without a key")
            found = [k for k in left if self.match(key, k, env)]
            if not lo <= len(found) <= (hi if hi is not None else len(found)):
                return False
            for k in found:
                if not self.match(value, left.pop(k), env):
                    return False
        return not left  # CDDL maps are closed: an unmatched key fails

    def match_array(self, members, items, env):
        if not members:
            return not items
        (lo, hi, key, value), rest = members[0], members[1:]
        if key is not None:
            raise CddlError(f"{self.name}.cddl: array member with a key")
        n = 0
        while n < lo:
            if n >= len(items) or not self.match(value, items[n], env):
                return False
            n += 1
        while True:
            if self.match_array(rest, items[n:], env):
                return True
            if (hi is not None and n >= hi) or n >= len(items) or not self.match(value, items[n], env):
                return False
            n += 1

    def validate(self, data, root):
        if root not in self.rules:
            raise CddlError(f"{self.name}.cddl has no rule {root}")
        try:
            value = decode(data, len(data))
        except Reject as e:
            return f"does not decode: {e}"
        if not self.match(("name", root, []), value):
            return f"does not match rule {root} of schemas/{self.name}.cddl"
        return None


# In-memory schemas that the static checks must reject, with the error each
# must report. Each would match its valid value if only match() were used.
CDDL_SELF_TESTS = [
    ("root = uint / undefined-rule", "root", b"\x00", "undefined rule undefined-rule"),
    ("root = uint / [* missing]", "root", b"\x00", "undefined rule missing"),
    ("root = uint / { 0 => bstr .size undefined-size }", "root", b"\x00", "undefined rule undefined-size"),
    ("root = uint / pair<uint>\npair<a, b> = [a, b]", "root", b"\x00", "pair takes 2 arguments"),
    ("root = uint / tstr .regexp 7", "root", b"\x00", ".regexp needs a text pattern"),
    ("root = uint / sized<tstr>\nsized<n> = bstr .size n", "root", b"\x00",
     "a range bound or size must be an integer"),
    ("root = uint / between<0, tstr>\nbetween<lo, hi> = lo .. hi", "root", b"\x00",
     "a range bound or size must be an integer"),
    ("root = uint / matching<7>\nmatching<p> = tstr .regexp p", "root", b"\x00",
     ".regexp needs a text pattern"),
    ("root = uint / sized<loop>\nsized<n> = bstr .size n\nloop = loop", "root", b"\x00",
     "cyclic rule reference: loop -> loop"),
    ("root = uint / sized<grow<uint>>\nsized<n> = bstr .size n\ngrow<x> = grow<[x]>", "root", b"\x00",
     "cyclic rule reference: grow -> grow"),
]


def cddl_self_test():
    """Each case must fail in Schema() itself, before any vector is matched."""
    problems = []
    for src, root, data, expected in CDDL_SELF_TESTS:
        rules = CddlParser(cddl_tokens(src)).rules()
        try:
            schema = Schema("self-test", rules)
        except CddlError as e:
            if expected not in str(e):
                problems.append(f"cddl self-test {src!r}: expected {expected!r}, got {e}")
            continue
        try:
            why = schema.validate(data, root)
            detail = f" ({why})" if why else f" and {data.hex()} matched"
        except CddlError as e:
            detail = f" and only validate() failed: {e}"
        problems.append(f"cddl self-test {src!r}: expected {expected!r}, but Schema() accepted it" + detail)
    return problems


# --------------------------------------------------------------------------
# Test keys and fixed values


def seed(name):
    return hashlib.sha256(b"secure-transfer-platform golden vector test key: " + name.encode()).digest()


class SigningKey:
    def __init__(self, name, appliance, purpose):
        self.name, self.appliance, self.purpose = name, appliance, purpose
        self.sk = Ed25519PrivateKey.from_private_bytes(seed(name))
        self.pk = self.sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.kid = key_id(self.pk)

    def trust(self):
        return {"appliance_id": self.appliance, "purpose": self.purpose, "kid": self.kid, "public_key": self.pk}


def x25519_public(name):
    sk = X25519PrivateKey.from_private_bytes(seed(name))
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


K_CONTROL = SigningKey("control-01 authorization-signing", "control-01", "authorization-signing")
K_SOURCE = SigningKey("source-01 manifest-signing", "source-01", "manifest-signing")
K_HIGH_RECEIPT = SigningKey("high-drop-01 receipt-signing-high", "high-drop-01", "receipt-signing-high")
K_LOW_RECEIPT = SigningKey("low-drop-01 receipt-signing-low", "low-drop-01", "receipt-signing-low")
K_PROMOTION = SigningKey("low-drop-01 promotion-signing", "low-drop-01", "promotion-signing")
K_ROGUE = SigningKey("rogue authorization-signing", "control-01", "authorization-signing")
TRUSTED = [K_CONTROL, K_SOURCE, K_HIGH_RECEIPT, K_LOW_RECEIPT, K_PROMOTION]
TRUST = [k.trust() for k in TRUSTED]
X_HIGH = x25519_public("recipient-high-01")
X_LOW = x25519_public("recipient-low-01")


def at(stamp):
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


def uuid7_of(stamp, n):
    ms = at(stamp) * 1000 + n
    r = hashlib.sha256(b"uuid " + str(n).encode()).digest()
    b = bytearray(ms.to_bytes(6, "big") + r[:10])
    b[6] = 0x70 | (b[6] & 0x0F)
    b[8] = 0x80 | (b[8] & 0x3F)
    return bytes(b)


def uuid_text(b):
    h = b.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def sign(key, payload_map, payload_bytes=None):
    payload = payload_bytes if payload_bytes is not None else enc(payload_map)
    prot = protected_header(key.kid)
    sig = key.sk.sign(sig_structure(prot, payload))
    return Tag(18, [prot, {}, payload, sig])


def sha(b):
    return hashlib.sha256(b).digest()


# --------------------------------------------------------------------------
# A coherent set of transfers. Each valid vector belongs to one of them.


def provenance(n, when):
    return {0: T_PROVENANCE, 1: 1,
            2: f"Synthetic originator {n}", 3: f"Synthetic test package {n}",
            4: at(when), 5: "Test environment", 6: "Integration testing"}


class Transfer:
    def __init__(self, n, rte, recips, issued, operator=None):
        self.n, self.route, self.recipients = n, rte, recips
        self.id = uuid7_of(issued, n)
        self.auth_map = {0: T_AUTHORIZATION, 1: 1, 2: self.id, 3: "control-01",
                         4: at(issued), 5: at(issued) + 86400, 6: rte,
                         7: provenance(n, issued)}
        if operator:
            self.auth_map[8] = operator
        self.auth = sign(K_CONTROL, self.auth_map)
        self.auth_bytes = enc(self.auth)
        self.content = f"synthetic collected file {n}\n".encode() * 3
        self.sealed_map = {0: T_SEALED, 1: 1, 2: self.auth, 3: sha(self.content), 4: self.content}
        # The ciphertext is a placeholder of the right shape, not age output.
        self.ciphertext = (f"PLACEHOLDER CIPHERTEXT {n}, NOT AGE OUTPUT ".encode()) * 2
        self.man_map = {0: T_MANIFEST, 1: 1, 2: self.id, 3: "source-01", 4: rte,
                        5: sha(self.auth_bytes), 6: at(issued) + 600,
                        7: sha(self.ciphertext), 8: len(self.ciphertext), 9: recips}
        self.man = sign(K_SOURCE, self.man_map)
        self.man_bytes = enc(self.man)
        self.pkg_map = {0: T_PACKAGE, 1: 1, 2: self.man, 3: self.ciphertext}
        self.pkg_bytes = enc(self.pkg_map)
        self.t = at(issued)


TA = Transfer(1, "HIGH", ["HIGH"], "2026-11-27T20:00:00Z", operator="op-0042")
TB = Transfer(2, "LOW", ["HIGH", "LOW"], "2026-11-27T20:05:00Z")
TC = Transfer(3, "LOW", ["LOW"], "2026-11-27T20:10:00Z", operator="op-0007")
TRANSFERS = [TA, TB, TC]


def low_receipt(t, outcome="COLLECTED"):
    return {0: T_COLLECTION_RECEIPT, 1: 1, 2: t.id, 3: "low-drop-01", 4: "LOW", 5: "DIRECT",
            6: "LOW", 7: sha(t.auth_bytes), 8: sha(t.man_bytes), 9: sha(t.ciphertext),
            10: t.t + 900, 11: outcome}


LOW_RECEIPT_B = sign(K_LOW_RECEIPT, low_receipt(TB))


def promotion_map(t, mode, approver=None):
    m = {0: T_PROMOTION, 1: 1, 2: t.id, 3: "low-drop-01", 4: "high-drop-01", 5: mode,
         6: t.t + 1200, 7: sha(t.auth_bytes), 8: sha(t.man_bytes),
         9: sha(enc(LOW_RECEIPT_B)) if t is TB else sha(enc(sign(K_LOW_RECEIPT, low_receipt(t))))}
    if approver:
        m[10] = approver
    return m


PROMOTION_B = sign(K_PROMOTION, promotion_map(TB, "AUTOMATIC"))


def high_receipt(t, ingest="DIRECT", outcome="COLLECTED", promotion=None):
    m = {0: T_COLLECTION_RECEIPT, 1: 1, 2: t.id, 3: "high-drop-01", 4: "HIGH", 5: ingest,
         6: t.route, 7: sha(t.auth_bytes), 8: sha(t.man_bytes), 9: sha(t.ciphertext),
         10: t.t + 1500, 11: outcome}
    if promotion is not None:
        m[12] = sha(enc(promotion))
    return m


HIGH_RECEIPT_A = sign(K_HIGH_RECEIPT, high_receipt(TA))


# --------------------------------------------------------------------------
# Vector building


def replace(m, **kv):
    out = dict(m)
    for k, v in kv.items():
        key = int(k[1:])
        if v is DELETE:
            out.pop(key, None)
        else:
            out[key] = v
    return out


DELETE = object()


def V(name, description, data):
    return {"name": name, "description": description, "bytes": data}


def X(name, description, data, error):
    return {"name": name, "description": description, "bytes": data, "error": error}


def splice_first(data, old, new):
    i = data.index(old)
    return data[:i] + new + data[i + len(old):]


def generic_invalid(valid_bytes, m, rtype, key_order_pair, sign_with=None):
    """Encoding faults that apply to every record. sign_with re-signs the payload."""
    wrap = (lambda p: enc(sign(sign_with, None, p))) if sign_with else (lambda p: p)
    out = []
    a, b = key_order_pair
    # Keys out of order: swap the encodings of two adjacent fields.
    items = sorted((enc(k), enc(x)) for k, x in m.items())
    ia = [k for k, _ in items].index(enc(a))
    ib = [k for k, _ in items].index(enc(b))
    items[ia], items[ib] = items[ib], items[ia]
    swapped = head(5, len(items)) + b"".join(k + x for k, x in items)
    out.append(X("keys-out-of-order", f"fields {a} and {b} swapped; map keys must be in bytewise order",
                 wrap(swapped), "NON_CANONICAL"))
    # Non-shortest integer for the schema version.
    out.append(X("non-shortest-integer", "schema_version written as 0x18 0x01 instead of 0x01",
                 wrap(enc(m | {1: Raw(b"\x18\x01")})), "NON_CANONICAL"))
    # Trailing bytes after the record.
    out.append(X("trailing-bytes", "one zero byte after the record", valid_bytes + b"\x00", "MALFORMED"))
    out.append(X("truncated", "last byte removed", valid_bytes[:-1], "MALFORMED"))
    out.append(X("unsupported-version", "schema_version 2",
                 wrap(enc(replace(m, k1=2))), "UNSUPPORTED_VERSION"))
    out.append(X("unknown-field", "an extra field with key 99",
                 wrap(enc(m | {99: 0})), "UNKNOWN_FIELD"))
    other = T_AUDIT_EVENT if rtype != T_AUDIT_EVENT else T_SUBMISSION
    out.append(X("wrong-record-type", f"record_type {other} where {rtype} is expected",
                 wrap(enc(replace(m, k0=other))), "WRONG_RECORD"))
    return out


def signed_invalid(t_map, key, rtype):
    env = sign(key, t_map)
    good = enc(env)
    prot, _, payload, sig = env.value
    out = generic_invalid(good, t_map, rtype, (2, 3), sign_with=key)
    tampered = enc(dict(t_map) | {2: uuid7_of("2026-11-27T21:00:00Z", 77)})
    out.append(X("modified-payload", "transfer_id changed after signing; signature kept",
                 enc(Tag(18, [prot, {}, tampered, sig])), "BAD_SIGNATURE"))
    flipped = bytearray(sig)
    flipped[0] ^= 1
    out.append(X("corrupted-signature", "one bit of the signature flipped",
                 enc(Tag(18, [prot, {}, payload, bytes(flipped)])), "BAD_SIGNATURE"))
    out.append(X("untrusted-key", "signed by a key that is not in the trust list",
                 enc(sign(SigningKey("rogue " + key.purpose, key.appliance, key.purpose), t_map)),
                 "UNTRUSTED_KEY"))
    out.append(X("issuer-mismatch", "signed by a trusted key that belongs to another appliance",
                 enc(sign(key, dict(t_map) | {3: key.appliance.replace("-01", "-02")})), "ISSUER_MISMATCH"))
    out.append(X("unprotected-header", "unprotected header carries the kid",
                 enc(Tag(18, [prot, {4: key.kid}, payload, sig])), "ENVELOPE"))
    out.append(X("untagged", "COSE_Sign1 without tag 18",
                 enc(env.value), "ENVELOPE"))
    other_alg = enc({1: -7, 4: key.kid})
    out.append(X("wrong-algorithm", "protected header names ES256 (-7)",
                 enc(Tag(18, [other_alg, {}, payload, key.sk.sign(sig_structure(other_alg, payload))])),
                 "ENVELOPE"))
    out.append(X("indefinite-array", "COSE_Sign1 array with indefinite length",
                 b"\xd2\x9f" + b"".join(enc(x) for x in env.value) + b"\xff", "NON_CANONICAL"))
    return out


def vectors():
    files = {}

    # 1. Authorization
    a = TA.auth_map
    files["authorization"] = (T_AUTHORIZATION, [
        V("high-with-operator", "HIGH authorization with an operator", TA.auth_bytes),
        V("low-promotable", "LOW authorization; the transfer is later promoted", TB.auth_bytes),
        V("low-with-operator", "LOW authorization with an operator", TC.auth_bytes),
        V("max-length-provenance", "every five-Ws text at its 128-byte limit",
          enc(sign(K_CONTROL, a | {7: provenance(1, "2026-11-27T19:00:00Z") |
                                   {2: "w" * 128, 3: "x" * 128, 5: "y" * 128, 6: "é" * 64}}))),
    ], signed_invalid(a, K_CONTROL, T_AUTHORIZATION) + [
        X("expired-before-issued", "expires_at equals issued_at",
          enc(sign(K_CONTROL, a | {5: a[4]})), "INCONSISTENT"),
        X("route-unknown", "route \"MEDIUM\"", enc(sign(K_CONTROL, a | {6: "MEDIUM"})), "BAD_VALUE"),
        X("route-lowercase", "route \"high\"; enums are case-sensitive",
          enc(sign(K_CONTROL, a | {6: "high"})), "BAD_VALUE"),
        X("uuid-v4", "transfer_id is a version 4 UUID",
          enc(sign(K_CONTROL, a | {2: bytes.fromhex("9b2e5a4c1d3f4e8a9b7c6d5e4f3a2b1c")})), "BAD_VALUE"),
        X("missing-route", "route absent", enc(sign(K_CONTROL, replace(a, k6=DELETE))), "MISSING_FIELD"),
        X("provenance-text-too-long", "who is 129 bytes",
          enc(sign(K_CONTROL, a | {7: a[7] | {2: "w" * 129}})), "BAD_VALUE"),
        X("provenance-unknown-field", "provenance carries a filename field",
          enc(sign(K_CONTROL, a | {7: a[7] | {7: "secret.txt"}})), "UNKNOWN_FIELD"),
        X("too-large", "envelope over 1024 bytes; size is checked before anything else",
          enc(sign(K_CONTROL, a | {7: a[7] | {2: "w" * 1000}})), "TOO_LARGE"),
        X("float-time", "issued_at written as a float",
          enc(sign(K_CONTROL, a | {4: Raw(b"\xfb" + struct.pack(">d", float(a[4])))})), "NON_CANONICAL"),
    ])

    # 2. Provenance (embedded; vectors are the bare map)
    p = provenance(1, "2026-11-27T20:00:00Z")
    files["provenance"] = (T_PROVENANCE, [
        V("basic", "the provenance of transfer 1", enc(p)),
        V("unicode", "non-ASCII text in every field",
          enc(p | {2: "Opérateur synthétique", 3: "Données d'essai", 5: "Salle 3, bâtiment B",
                   6: "Essai d'intégration"})),
        V("epoch-when", "when at the Unix epoch", enc(p | {4: 0})),
        V("max-when", "when at 9999-12-31T23:59:59Z", enc(p | {4: MAX_TIME})),
    ], generic_invalid(enc(p), p, T_PROVENANCE, (2, 3)) + [
        X("empty-text", "what is empty", enc(p | {3: ""}), "BAD_VALUE"),
        X("control-character", "why contains a newline", enc(p | {6: "line one\nline two"}), "BAD_VALUE"),
        X("when-too-late", "when after 9999-12-31T23:59:59Z", enc(p | {4: MAX_TIME + 1}), "BAD_VALUE"),
        X("negative-when", "when is -1", enc(p | {4: -1}), "BAD_VALUE"),
        X("missing-why", "why absent", enc(replace(p, k6=DELETE)), "MISSING_FIELD"),
        X("invalid-utf8", "who contains the byte 0xff",
          splice_first(enc(p), enc(p[2]), head(3, len(p[2])) + b"\xff" + p[2].encode()[1:]), "MALFORMED"),
        X("text-key", "a field keyed by the text \"who\"", enc(p | {"who": "x"}), "UNKNOWN_FIELD"),
        X("duplicate-key", "key 2 appears twice",
          head(5, len(p) + 1) + b"".join(enc(k) + enc(v) for k, v in sorted(p.items()) if k <= 2)
          + enc(2) + enc("again") + b"".join(enc(k) + enc(v) for k, v in sorted(p.items()) if k > 2),
          "NON_CANONICAL"),
    ])

    # 3. Manifest
    mm = TA.man_map
    files["manifest"] = (T_MANIFEST, [
        V("high", "HIGH transfer, HIGH recipients only", TA.man_bytes),
        V("low-dual-recipient", "LOW transfer encrypted to HIGH and LOW", TB.man_bytes),
        V("low-only", "LOW transfer encrypted to LOW only", TC.man_bytes),
    ], signed_invalid(mm, K_SOURCE, T_MANIFEST) + [
        X("high-to-low-recipient", "a HIGH transfer also encrypted to LOW",
          enc(sign(K_SOURCE, mm | {9: ["HIGH", "LOW"]})), "INCONSISTENT"),
        X("route-not-in-recipients", "LOW transfer encrypted to HIGH only",
          enc(sign(K_SOURCE, TC.man_map | {9: ["HIGH"]})), "INCONSISTENT"),
        X("recipients-unsorted", "recipients [LOW, HIGH]",
          enc(sign(K_SOURCE, TB.man_map | {9: ["LOW", "HIGH"]})), "BAD_VALUE"),
        X("recipients-empty", "no recipients", enc(sign(K_SOURCE, mm | {9: []})), "BAD_VALUE"),
        X("short-digest", "ciphertext_digest of 31 bytes",
          enc(sign(K_SOURCE, mm | {7: mm[7][:31]})), "BAD_VALUE"),
        X("oversize", "ciphertext_size above the parser ceiling",
          enc(sign(K_SOURCE, mm | {8: MAX_PACKAGE + 1})), "BAD_VALUE"),
        X("signed-by-control", "a manifest signed with the CONTROL authorization key",
          enc(sign(K_CONTROL, mm | {3: "control-01"})), "UNTRUSTED_KEY"),
    ])

    # 4. Package
    pm = TA.pkg_map
    files["package"] = (T_PACKAGE, [
        V("high", "package of transfer 1", TA.pkg_bytes),
        V("low-dual-recipient", "package of transfer 2", TB.pkg_bytes),
        V("low-only", "package of transfer 3", TC.pkg_bytes),
    ], generic_invalid(TA.pkg_bytes, pm, T_PACKAGE, (2, 3)) + [
        X("corrupted-ciphertext", "one byte of the ciphertext changed",
          enc(pm | {3: b"Q" + TA.ciphertext[1:]}), "INCONSISTENT"),
        X("truncated-ciphertext", "last byte of the ciphertext missing",
          enc(pm | {3: TA.ciphertext[:-1]}), "INCONSISTENT"),
        X("swapped-manifest", "transfer 1's ciphertext under transfer 2's manifest",
          enc(pm | {2: TB.man}), "INCONSISTENT"),
        X("manifest-tampered", "manifest route changed to LOW after signing",
          enc(pm | {2: Tag(18, TA.man.value[:2] + [enc(TA.man_map | {4: "LOW", 9: ["LOW"]})]
                         + TA.man.value[3:])}), "BAD_SIGNATURE"),
        X("manifest-as-bytes", "manifest carried as a byte string, not an embedded COSE_Sign1",
          enc(pm | {2: TA.man_bytes}), "ENVELOPE"),
        X("empty-ciphertext", "zero-length ciphertext", enc(pm | {3: b""}), "BAD_VALUE"),
        X("missing-ciphertext", "ciphertext absent", enc(replace(pm, k3=DELETE)), "MISSING_FIELD"),
    ])

    # 4a. Sealed contents (inside the ciphertext of a package)
    sm = TA.sealed_map
    files["sealed"] = (T_SEALED, [
        V("high", "sealed contents of transfer 1", enc(sm)),
        V("low-dual-recipient", "sealed contents of transfer 2", enc(TB.sealed_map)),
        V("low-only", "sealed contents of transfer 3", enc(TC.sealed_map)),
    ], generic_invalid(enc(sm), sm, T_SEALED, (3, 4)) + [
        X("content-digest-mismatch", "content changed, digest kept",
          enc(sm | {4: b"tampered" + TA.content[8:]}), "INCONSISTENT"),
        X("authorization-forged", "authorization signed by an untrusted key",
          enc(sm | {2: sign(K_ROGUE, TA.auth_map)}), "UNTRUSTED_KEY"),
        X("authorization-modified", "authorization route changed after signing",
          enc(sm | {2: Tag(18, TA.auth.value[:2] + [enc(TA.auth_map | {6: "LOW"})] + TA.auth.value[3:])}),
          "BAD_SIGNATURE"),
    ])

    # 5. CDS submission
    def sub(t, attempt, status="CDS_SUBMITTED", reason=None):
        m = {0: T_SUBMISSION, 1: 1, 2: t.id, 3: "source-01", 4: t.route,
             5: "route-high" if t.route == "HIGH" else "route-low", 6: sha(t.pkg_bytes),
             7: len(t.pkg_bytes), 8: t.t + 660 + attempt, 9: attempt, 10: status}
        if reason:
            m[11] = reason
        return m
    s = sub(TA, 1)
    files["submission"] = (T_SUBMISSION, [
        V("high-first-copy", "transfer 1, first copy submitted", enc(s)),
        V("high-second-copy", "transfer 1, second copy submitted", enc(sub(TA, 2))),
        V("low-submitted", "transfer 2 submitted on route-low", enc(sub(TB, 1))),
        V("low-rejected", "transfer 3 rejected by the CDS", enc(sub(TC, 1, "TRANSFER_FAILED", "CDS_REJECTED"))),
    ], generic_invalid(enc(s), s, T_SUBMISSION, (4, 5)) + [
        X("high-on-low-flow", "a HIGH transfer recorded on route-low", enc(s | {5: "route-low"}), "INCONSISTENT"),
        X("delivered-status", "status DELIVERED; submission is not delivery",
          enc(s | {10: "DELIVERED"}), "BAD_VALUE"),
        X("reason-on-success", "a reason on CDS_SUBMITTED", enc(s | {11: "NONE"}), "INCONSISTENT"),
        X("attempt-zero", "attempt 0", enc(s | {9: 0}), "BAD_VALUE"),
        X("free-text-reason", "reason is free text", enc(sub(TC, 1, "TRANSFER_FAILED", "disk full on /srv")),
          "BAD_VALUE"),
    ])

    # 6. Gateway receipt
    def gw(t, gateway, rte, outcome, manifest=True, reason=None):
        m = {0: T_GATEWAY_RECEIPT, 1: 1, 2: t.id, 3: gateway, 4: rte, 5: sha(t.pkg_bytes),
             6: len(t.pkg_bytes), 7: t.t + 700, 8: outcome}
        if manifest:
            m[9] = sha(t.man_bytes)
        if reason:
            m[10] = reason
        return m
    g = gw(TA, "gateway-high-01", "HIGH", "GATEWAY_RECEIVED")
    files["gateway-receipt"] = (T_GATEWAY_RECEIPT, [
        V("high-received", "transfer 1 received by the HIGH gateway", enc(g)),
        V("high-duplicate", "second copy of transfer 1", enc(gw(TA, "gateway-high-01", "HIGH", "DUPLICATE"))),
        V("low-received", "transfer 2 received by the LOW gateway",
          enc(gw(TB, "gateway-low-01", "LOW", "GATEWAY_RECEIVED"))),
        V("wrong-route", "transfer 1 found in the LOW gateway's spool",
          enc(gw(TA, "gateway-low-01", "LOW", "WRONG_ROUTE", reason="SIGNED_ROUTE_HIGH"))),
        V("quarantined", "a package whose manifest did not verify",
          enc(gw(TC, "gateway-low-01", "LOW", "QUARANTINED", manifest=False, reason="BAD_SIGNATURE"))),
    ], generic_invalid(enc(g), g, T_GATEWAY_RECEIPT, (7, 8)) + [
        X("received-without-manifest", "GATEWAY_RECEIVED with no manifest_digest",
          enc(replace(g, k9=DELETE)), "INCONSISTENT"),
        X("delivered-outcome", "outcome DELIVERED", enc(g | {8: "DELIVERED"}), "BAD_VALUE"),
        X("reason-on-received", "a reason on GATEWAY_RECEIVED", enc(g | {10: "OK"}), "INCONSISTENT"),
        X("bad-gateway-id", "gateway id with upper case", enc(g | {3: "Gateway-High-01"}), "BAD_VALUE"),
    ])

    # 7. Collection receipt
    hr = high_receipt(TA)
    files["collection-receipt"] = (T_COLLECTION_RECEIPT, [
        V("high-direct", "transfer 1 collected directly by HIGH-DROP", enc(HIGH_RECEIPT_A)),
        V("low-direct", "transfer 2 collected by LOW-DROP", enc(LOW_RECEIPT_B)),
        V("high-promoted", "transfer 2 collected by HIGH-DROP after promotion",
          enc(sign(K_HIGH_RECEIPT, high_receipt(TB, "PROMOTED", promotion=PROMOTION_B)))),
        V("high-duplicate", "second copy of transfer 1", enc(sign(K_HIGH_RECEIPT, high_receipt(TA, outcome="DUPLICATE")))),
        V("high-quarantined", "transfer 1 conflicting content",
          enc(sign(K_HIGH_RECEIPT, high_receipt(TA, outcome="QUARANTINED") | {13: "CONFLICTING_CONTENT"}))),
    ], signed_invalid(hr, K_HIGH_RECEIPT, T_COLLECTION_RECEIPT) + [
        X("low-key-signs-high", "LOW-DROP's receipt key signs a HIGH collection receipt",
          enc(sign(K_LOW_RECEIPT, hr | {3: "low-drop-01"})), "ISSUER_MISMATCH"),
        X("low-promoted", "LOW collection claiming PROMOTED",
          enc(sign(K_LOW_RECEIPT, low_receipt(TB) | {5: "PROMOTED", 12: sha(enc(PROMOTION_B))})),
          "INCONSISTENT"),
        X("promoted-without-record", "PROMOTED without promotion_digest",
          enc(sign(K_HIGH_RECEIPT, high_receipt(TB, "PROMOTED"))), "INCONSISTENT"),
        X("promoted-high", "a HIGH transfer recorded as promoted",
          enc(sign(K_HIGH_RECEIPT, high_receipt(TA, "PROMOTED", promotion=PROMOTION_B))), "INCONSISTENT"),
        X("delivered-outcome", "outcome DELIVERED", enc(sign(K_HIGH_RECEIPT, hr | {11: "DELIVERED"})),
          "BAD_VALUE"),
    ])

    # 8. Promotion
    pr = promotion_map(TB, "AUTOMATIC")
    files["promotion"] = (T_PROMOTION, [
        V("automatic", "transfer 2 promoted automatically", enc(PROMOTION_B)),
        V("manual", "transfer 2 promoted with an approver", enc(sign(K_PROMOTION, promotion_map(TB, "MANUAL", "op-0042")))),
        V("selective", "transfer 2 promoted by selection", enc(sign(K_PROMOTION, promotion_map(TB, "SELECTIVE")))),
    ], signed_invalid(pr, K_PROMOTION, T_PROMOTION) + [
        X("manual-without-approver", "MANUAL with no approver",
          enc(sign(K_PROMOTION, promotion_map(TB, "MANUAL"))), "INCONSISTENT"),
        X("automatic-with-approver", "AUTOMATIC naming an approver",
          enc(sign(K_PROMOTION, promotion_map(TB, "AUTOMATIC", "op-0042"))), "INCONSISTENT"),
        X("to-itself", "destination is the promoter", enc(sign(K_PROMOTION, pr | {4: "low-drop-01"})),
          "INCONSISTENT"),
        X("signed-by-receipt-key", "signed with LOW-DROP's receipt key", enc(sign(K_LOW_RECEIPT, pr)),
          "UNTRUSTED_KEY"),
    ])

    # 9. Audit event
    def ev(n, appliance, stamp, event, evidence="LOCAL", transfer=None, evidence_digest=None, reason=None):
        m = {0: T_AUDIT_EVENT, 1: 1, 2: uuid7_of(stamp, 100 + n), 3: appliance, 4: n,
             5: at(stamp), 6: event, 7: evidence}
        if transfer:
            m[8] = transfer.id
        if evidence_digest:
            m[9] = evidence_digest
        if reason:
            m[10] = reason
        return m
    e = ev(1, "control-01", "2026-11-27T20:00:00Z", "AUTHORIZATION_CREATED", transfer=TA)
    done = ev(9, "control-01", "2026-11-27T20:30:00Z", "ACCOUNTABILITY_COMPLETE", "AUTHENTICATED", TA,
              sha(enc(HIGH_RECEIPT_A)))
    files["audit-event"] = (T_AUDIT_EVENT, [
        V("authorization-created", "CONTROL created transfer 1's authorization", enc(e)),
        V("cds-submitted", "SOURCE submitted transfer 1",
          enc(ev(2, "source-01", "2026-11-27T20:11:01Z", "CDS_SUBMITTED", transfer=TA))),
        V("accountability-complete", "CONTROL verified HIGH-DROP's receipt for transfer 1", enc(done)),
        V("quarantined-unnamed", "a gateway quarantined a file with no usable transfer id",
          enc(ev(3, "gateway-high-01", "2026-11-27T20:12:00Z", "QUARANTINED", reason="BAD_FILE_NAME"))),
    ], generic_invalid(enc(e), e, T_AUDIT_EVENT, (5, 6)) + [
        X("complete-but-local", "ACCOUNTABILITY_COMPLETE observed locally only",
          enc(replace(done, k7="LOCAL", k9=DELETE)), "INCONSISTENT"),
        X("authenticated-without-evidence", "AUTHENTICATED with no evidence_digest",
          enc(replace(done, k9=DELETE)), "INCONSISTENT"),
        X("delivered-event", "event DELIVERED, which is not a lifecycle event",
          enc(e | {6: "DELIVERED"}), "BAD_VALUE"),
        X("free-text-reason", "reason is free text", enc(e | {10: "Operator said OK"}), "BAD_VALUE"),
        X("event-id-v4", "event_id is a version 4 UUID",
          enc(e | {2: bytes.fromhex("9b2e5a4c1d3f4e8a9b7c6d5e4f3a2b1c")}), "BAD_VALUE"),
    ])

    # 10. Appliance identity and configuration
    def own(k):
        return {1: k.purpose, 2: "ed25519", 3: k.kid, 4: k.pk}

    def trusted(k):
        return {1: k.appliance, 2: k.purpose, 3: "ed25519", 4: k.kid, 5: k.pk}

    def xtrusted(holder, purpose_, pk):
        return {1: holder, 2: purpose_, 3: "x25519", 4: key_id(pk), 5: pk}

    def appl(aid, role, keys, trust):
        return {0: T_APPLIANCE, 1: 1, 2: aid, 3: role, 4: "test", 5: MAX_PACKAGE, 6: keys, 7: trust,
                8: at("2026-11-27T00:00:00Z")}
    src = appl("source-01", "SOURCE", [own(K_SOURCE)],
               [trusted(K_CONTROL), xtrusted("recipient-high-01", "recipient-high", X_HIGH),
                xtrusted("recipient-low-01", "recipient-low", X_LOW)])
    files["appliance"] = (T_APPLIANCE, [
        V("source", "SOURCE trusting CONTROL and both recipient sets", enc(src)),
        V("control", "CONTROL trusting both receipt keys",
          enc(appl("control-01", "CONTROL", [own(K_CONTROL)], [trusted(K_HIGH_RECEIPT), trusted(K_LOW_RECEIPT)]))),
        V("high-gateway", "HIGH-GATEWAY with no signing key of its own",
          enc(appl("gateway-high-01", "HIGH-GATEWAY", [], [trusted(K_SOURCE)]))),
        V("high-drop", "HIGH-DROP trusting SOURCE and LOW-DROP",
          enc(appl("high-drop-01", "HIGH-DROP", [own(K_HIGH_RECEIPT)],
                   [trusted(K_SOURCE), trusted(K_LOW_RECEIPT), trusted(K_PROMOTION)]))),
        V("low-drop", "LOW-DROP with receipt and promotion keys",
          enc(appl("low-drop-01", "LOW-DROP", [own(K_LOW_RECEIPT), own(K_PROMOTION)], [trusted(K_SOURCE)]))),
    ], generic_invalid(enc(src), src, T_APPLIANCE, (3, 4)) + [
        X("kid-mismatch", "kid not derived from the public key",
          enc(src | {6: [own(K_SOURCE) | {3: K_CONTROL.kid}]}), "INCONSISTENT"),
        X("private-key-field", "a key entry carrying a private key",
          enc(src | {6: [own(K_SOURCE) | {5: seed(K_SOURCE.name)}]}), "UNKNOWN_FIELD"),
        X("gateway-with-signing-key", "a gateway holding a manifest-signing key",
          enc(appl("gateway-high-01", "HIGH-GATEWAY", [own(K_SOURCE)], [trusted(K_SOURCE)])), "INCONSISTENT"),
        X("low-drop-trusts-high-receipts", "LOW-DROP trusting HIGH-DROP's receipt key",
          enc(appl("low-drop-01", "LOW-DROP", [own(K_LOW_RECEIPT)], [trusted(K_HIGH_RECEIPT)])),
          "INCONSISTENT"),
        X("alg-mismatch", "a recipient key labelled ed25519",
          enc(src | {7: [trusted(K_CONTROL), xtrusted("recipient-high-01", "recipient-high", X_HIGH) | {3: "ed25519"}]}),
          "INCONSISTENT"),
        X("unknown-role", "role GATEWAY", enc(src | {3: "GATEWAY"}), "BAD_VALUE"),
        X("unknown-environment", "environment staging", enc(src | {4: "staging"}), "BAD_VALUE"),
        X("size-above-limit", "max_package_size above the parser ceiling", enc(src | {5: MAX_PACKAGE + 1}),
          "BAD_VALUE"),
    ])
    return files


# --------------------------------------------------------------------------
# Promotion bundles: what HIGH-DROP receives from LOW-DROP. Every record in
# every bundle below is signed by a trusted key and verifies on its own; the
# invalid bundles differ only in how the three records bind together.

K_LOW_RECEIPT_2 = SigningKey("low-drop-02 receipt-signing-low", "low-drop-02", "receipt-signing-low")
BUNDLE_TRUST = TRUST + [K_LOW_RECEIPT_2.trust()]
LOCAL = "high-drop-01"


def bundle_vectors():
    def promo(t, receipt_env, **kv):
        m = {0: T_PROMOTION, 1: 1, 2: t.id, 3: "low-drop-01", 4: LOCAL, 5: "AUTOMATIC",
             6: t.t + 1200, 7: sha(t.auth_bytes), 8: sha(t.man_bytes), 9: sha(enc(receipt_env))}
        for k, v in kv.items():
            if v is DELETE:
                m.pop(int(k[1:]))
            else:
                m[int(k[1:])] = v
        return enc(sign(K_PROMOTION, m))

    def B(name, description, pkg, receipt_env, promotion, error=None):
        out = {"name": name, "description": description, "local_appliance": LOCAL,
               "package": pkg, "low_receipt": enc(receipt_env), "promotion": promotion}
        if error:
            out["error"] = error
        return out

    rb = LOW_RECEIPT_B
    pb = TB.pkg_bytes
    rb_dup = sign(K_LOW_RECEIPT, low_receipt(TB, "DUPLICATE"))
    ra = sign(K_LOW_RECEIPT, low_receipt(TA))
    rc_ = sign(K_LOW_RECEIPT, low_receipt(TC))
    quarantined = sign(K_LOW_RECEIPT, low_receipt(TB, "QUARANTINED") | {13: "CONFLICTING_CONTENT"})
    receipt_tc_id = sign(K_LOW_RECEIPT, low_receipt(TB) | {2: TC.id})
    other_receiver = sign(K_LOW_RECEIPT_2, low_receipt(TB) | {3: "low-drop-02"})
    high = sign(K_HIGH_RECEIPT, high_receipt(TB, "PROMOTED", promotion=PROMOTION_B))
    valid = [
        B("automatic", "transfer 2: package, LOW-DROP's receipt and an AUTOMATIC promotion",
          pb, rb, enc(PROMOTION_B)),
        B("manual", "transfer 2 promoted with an approver", pb, rb,
          enc(sign(K_PROMOTION, promotion_map(TB, "MANUAL", "op-0042")))),
        B("selective", "transfer 2 promoted by selection", pb, rb,
          enc(sign(K_PROMOTION, promotion_map(TB, "SELECTIVE")))),
    ]
    invalid = [
        B("original-route-high", "transfer 1 (HIGH) with a LOW receipt and a promotion for it",
          TA.pkg_bytes, ra, promo(TA, ra), "BUNDLE_MISMATCH"),
        B("high-receipt", "a HIGH collection receipt in place of LOW-DROP's", pb, high,
          promo(TB, high), "BUNDLE_MISMATCH"),
        B("other-destination", "promotion addressed to high-drop-02", pb, rb,
          promo(TB, rb, k4="high-drop-02"), "BUNDLE_MISMATCH"),
        B("promotion-transfer-id", "promotion names transfer 3; every digest is transfer 2's", pb, rb,
          promo(TB, rb, k2=TC.id), "BUNDLE_MISMATCH"),
        B("receipt-other-transfer", "LOW receipt and promotion of transfer 3 with transfer 2's package",
          pb, rc_, promo(TC, rc_), "BUNDLE_MISMATCH"),
        B("receipt-transfer-id-only", "only the LOW receipt names transfer 3; its digests, the package "
          "and the promotion (signed over this receipt's digest) are transfer 2's",
          pb, receipt_tc_id, promo(TB, receipt_tc_id), "BUNDLE_MISMATCH"),
        B("promoter-not-receiver", "receipt signed by low-drop-02, promotion by low-drop-01", pb,
          other_receiver, promo(TB, other_receiver), "BUNDLE_MISMATCH"),
        B("receipt-manifest-digest", "receipt manifest_digest is transfer 3's",
          pb, sign(K_LOW_RECEIPT, low_receipt(TB) | {8: sha(TC.man_bytes)}),
          promo(TB, sign(K_LOW_RECEIPT, low_receipt(TB) | {8: sha(TC.man_bytes)})), "BUNDLE_MISMATCH"),
        B("receipt-authorization-digest", "receipt authorization_digest is transfer 3's",
          pb, sign(K_LOW_RECEIPT, low_receipt(TB) | {7: sha(TC.auth_bytes)}),
          promo(TB, sign(K_LOW_RECEIPT, low_receipt(TB) | {7: sha(TC.auth_bytes)})), "BUNDLE_MISMATCH"),
        B("receipt-ciphertext-digest", "receipt ciphertext_digest is transfer 3's",
          pb, sign(K_LOW_RECEIPT, low_receipt(TB) | {9: sha(TC.ciphertext)}),
          promo(TB, sign(K_LOW_RECEIPT, low_receipt(TB) | {9: sha(TC.ciphertext)})), "BUNDLE_MISMATCH"),
        B("promotion-manifest-digest", "promotion manifest_digest is transfer 3's", pb, rb,
          promo(TB, rb, k8=sha(TC.man_bytes)), "BUNDLE_MISMATCH"),
        B("promotion-authorization-digest", "promotion authorization_digest is transfer 3's", pb, rb,
          promo(TB, rb, k7=sha(TC.auth_bytes)), "BUNDLE_MISMATCH"),
        B("promotion-receipt-digest", "promotion names a different valid LOW receipt (the DUPLICATE one)",
          pb, rb, promo(TB, rb_dup), "BUNDLE_MISMATCH"),
        B("quarantined-collection", "LOW-DROP quarantined the package, then promoted it", pb, quarantined,
          promo(TB, quarantined), "NOT_ELIGIBLE"),
        B("package-tampered", "ciphertext changed in the package; receipt and promotion untouched",
          enc(TB.pkg_map | {3: b"Q" + TB.ciphertext[1:]}), rb, enc(PROMOTION_B), "INCONSISTENT"),
    ]
    return valid, invalid


def check_bundles(valid, invalid, schemas):
    problems = []
    names = [v["name"] for v in valid + invalid]
    if len(set(names)) != len(names):
        problems.append("promotion-bundle: duplicate vector names")
    # The BUNDLE_MISMATCH and NOT_ELIGIBLE bundles hold three records that each
    # verify on their own, signatures included: only the binding is wrong.
    for v in invalid:
        if v["error"] not in ("BUNDLE_MISMATCH", "NOT_ELIGIBLE"):
            continue
        for part, rtype in (("package", T_PACKAGE), ("low_receipt", T_COLLECTION_RECEIPT),
                            ("promotion", T_PROMOTION)):
            try:
                verify(v[part], rtype, BUNDLE_TRUST)
            except Reject as e:
                problems.append(f"promotion-bundle/{v['name']}: {part} does not verify on its own: {e}")
    for v in valid:
        for part, schema in (("package", "package"), ("low_receipt", "collection-receipt"),
                             ("promotion", "promotion")):
            why = schemas[schema].validate(v[part], CDDL_ROOT.get(schema, schema))
            if why:
                problems.append(f"promotion-bundle/{v['name']}: {part} {why}")
        try:
            verify_bundle(v["package"], v["low_receipt"], v["promotion"], v["local_appliance"], BUNDLE_TRUST)
        except Reject as e:
            problems.append(f"promotion-bundle/{v['name']}: expected valid, got {e}")
    for v in invalid:
        try:
            verify_bundle(v["package"], v["low_receipt"], v["promotion"], v["local_appliance"], BUNDLE_TRUST)
            problems.append(f"promotion-bundle/{v['name']}: expected {v['error']}, but it verified")
        except Reject as e:
            if e.code != v["error"]:
                problems.append(f"promotion-bundle/{v['name']}: expected {v['error']}, got {e}")
    return problems


def render_bundles(valid, invalid):
    out = {
        "record": "Promotion bundle: package, LOW collection receipt and promotion record, checked together",
        "schema": None,
        "parts": {"package": "schemas/package.cddl", "low_receipt": "schemas/collection-receipt.cddl",
                  "promotion": "schemas/promotion.cddl"},
        "spec": "docs/PROTOCOL.md, \"8a. Promotion bundle checks\"",
        "note": "Generated by tests/fixtures/vectors/generate.py. Do not edit by hand.",
        "trust": [{"appliance_id": t["appliance_id"], "purpose": t["purpose"],
                   "kid": t["kid"].hex(), "public_key": t["public_key"].hex()} for t in BUNDLE_TRUST],
    }
    for group, items in (("valid", valid), ("invalid", invalid)):
        out[group] = []
        for v in items:
            item = {"name": v["name"], "description": v["description"], "local_appliance": v["local_appliance"],
                    "package": v["package"].hex(), "low_receipt": v["low_receipt"].hex(),
                    "promotion": v["promotion"].hex()}
            if "error" in v:
                item["error"] = v["error"]
            out[group].append(item)
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------
# Profile vectors: steps 1 to 3 only, on items that are not records.


def nest(n, inner=b"\x80", wrap=b"\x81"):
    """n arrays in total: n - 1 one-item arrays around an innermost empty one."""
    return wrap * (n - 1) + inner


def profile_vectors():
    valid = [
        V("depth-8-empty-arrays", "eight nested arrays, the innermost empty", nest(8)),
        V("depth-8-with-integer", "eight nested arrays around the integer 0", b"\x81" * 8 + b"\x00"),
        V("depth-8-tag-and-arrays", "tag 18 around seven nested arrays: eight levels", b"\xd2" + nest(7)),
        V("depth-8-maps", "eight nested maps {0: {0: ... {}}}", b"\xa1\x00" * 7 + b"\xa0"),
        V("depth-8-innermost-tag", "seven nested arrays around tag 18 around the integer 0: eight levels",
          b"\x81" * 7 + b"\xd2\x00"),
    ]
    invalid = [
        X("depth-9-empty-arrays", "nine nested arrays, the innermost empty", nest(9), "MALFORMED"),
        X("depth-9-with-integer", "nine nested arrays around the integer 0", b"\x81" * 9 + b"\x00", "MALFORMED"),
        X("depth-9-tag-and-arrays", "tag 18 around eight nested arrays: nine levels; tags count",
          b"\xd2" + nest(8), "MALFORMED"),
        X("depth-9-innermost-tag", "eight nested arrays around tag 18 around the integer 0: "
          "the tag is the ninth level", b"\x81" * 8 + b"\xd2\x00", "MALFORMED"),
        X("text-chunk-split-utf8", "indefinite text whose two chunks split the two-byte character U+00A2",
          bytes.fromhex("7f61c261a2ff"), "MALFORMED"),
        X("depth-9-maps", "nine nested maps", b"\xa1\x00" * 8 + b"\xa0", "MALFORMED"),
        X("depth-9-indefinite", "nine nested arrays, the innermost of indefinite length",
          b"\x81" * 8 + b"\x9f\xff", "MALFORMED"),
        X("float", "the float 0.0", b"\xf9\x00\x00", "NON_CANONICAL"),
        X("simple-true", "the simple value true", b"\xf5", "NON_CANONICAL"),
        X("other-tag", "tag 24 around a byte string", b"\xd8\x18\x41\x00", "NON_CANONICAL"),
    ]
    return valid, invalid


def check_profile(valid, invalid):
    problems = []
    for v in valid:
        try:
            decode(v["bytes"], MAX_PACKAGE)
        except Reject as e:
            problems.append(f"cbor-profile/{v['name']}: expected valid, got {e}")
    for v in invalid:
        try:
            decode(v["bytes"], MAX_PACKAGE)
            problems.append(f"cbor-profile/{v['name']}: expected {v['error']}, but it decoded")
        except Reject as e:
            if e.code != v["error"]:
                problems.append(f"cbor-profile/{v['name']}: expected {v['error']}, got {e}")
    return problems


def render_profile(valid, invalid):
    out = {
        "record": "Canonical encoding profile: items that are not records, checked by steps 1 to 3 only",
        "schema": None,
        "spec": "docs/PROTOCOL.md, \"Canonical encoding\"",
        "note": "Generated by tests/fixtures/vectors/generate.py. Do not edit by hand.",
        "valid": [{"name": v["name"], "description": v["description"], "hex": v["bytes"].hex(),
                   "diag": try_diag(v["bytes"])} for v in valid],
        "invalid": [{"name": v["name"], "description": v["description"], "hex": v["bytes"].hex(),
                     "error": v["error"]} for v in invalid],
    }
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------
# Output


def diag(v):
    if isinstance(v, bool) or v is None:
        raise TypeError
    if isinstance(v, int):
        return str(v)
    if isinstance(v, bytes):
        return "h'" + v.hex() + "'"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(diag(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{diag(k)}: {diag(x)}" for k, x in sorted(v.items(), key=lambda kv: enc(kv[0]))) + "}"
    if isinstance(v, Tag):
        return f"{v.number}({diag(v.value)})"
    raise TypeError(type(v))


def try_diag(data):
    try:
        return diag(decode(data, MAX_PACKAGE + 4096))
    except (Reject, TypeError):
        return None


NAMES = {
    "authorization": "Transfer authorization",
    "provenance": "Five Ws provenance",
    "manifest": "Source processing manifest",
    "package": "Encrypted package descriptor",
    "sealed": "Sealed package contents (inside a package's ciphertext)",
    "submission": "CDS submission record",
    "gateway-receipt": "Gateway receipt",
    "collection-receipt": "Cloud collection receipt",
    "promotion": "Promotion record",
    "audit-event": "Audit event",
    "appliance": "Appliance identity and configuration",
}


def render(name, rtype, valid, invalid):
    out = {
        "record": NAMES[name],
        "record_type": rtype,
        "schema_version": 1,
        "schema": f"schemas/{name}.cddl",
        "spec": "docs/PROTOCOL.md",
        "signed": rtype in SIGNED,
        "note": "Generated by tests/fixtures/vectors/generate.py. Do not edit by hand.",
    }
    if rtype in SIGNED or rtype in (T_PACKAGE, T_SEALED):
        out["trust"] = [{"appliance_id": t["appliance_id"], "purpose": t["purpose"],
                         "kid": t["kid"].hex(), "public_key": t["public_key"].hex()} for t in TRUST]
    out["valid"] = []
    for v in valid:
        item = {"name": v["name"], "description": v["description"], "hex": v["bytes"].hex(),
                "sha256": sha(v["bytes"]).hex(), "diag": try_diag(v["bytes"])}
        if rtype in SIGNED:
            item["payload_diag"] = diag(decode(decode(v["bytes"], MAX_PACKAGE).value[2], MAX_PACKAGE))
        out["valid"].append(item)
    out["invalid"] = []
    for v in invalid:
        item = {"name": v["name"], "description": v["description"], "hex": v["bytes"].hex(),
                "error": v["error"]}
        d = try_diag(v["bytes"])
        if d is not None:
            item["diag"] = d
        out["invalid"].append(item)
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


def check_all(files, schemas):
    problems = []
    for name, (rtype, valid, invalid) in files.items():
        names = [v["name"] for v in valid + invalid]
        if len(set(names)) != len(names):
            problems.append(f"{name}: duplicate vector names")
        if len(valid) < 3 or len(invalid) < 3:
            problems.append(f"{name}: needs at least three valid and three invalid vectors")
        for v in valid:
            # The schema, including every embedded and .cbor-wrapped payload.
            why = schemas[name].validate(v["bytes"], CDDL_ROOT.get(name, name))
            if why:
                problems.append(f"{name}/{v['name']}: {why}")
            try:
                verify(v["bytes"], rtype, TRUST)
            except Reject as e:
                problems.append(f"{name}/{v['name']}: expected valid, got {e}")
        for v in invalid:
            try:
                verify(v["bytes"], rtype, TRUST)
                problems.append(f"{name}/{v['name']}: expected {v['error']}, but it verified")
            except Reject as e:
                if e.code != v["error"]:
                    problems.append(f"{name}/{v['name']}: expected {v['error']}, got {e}")
    return problems


def main(argv):
    files = vectors()
    self_test = cddl_self_test()
    if self_test:
        for p in self_test:
            print(p, file=sys.stderr)
        return 1
    try:
        schemas = {name: Schema(name) for name in CDDL_FILES}
    except CddlError as e:
        print(f"schemas: {e}", file=sys.stderr)
        return 1
    try:
        problems = check_all(files, schemas)
        bundles = bundle_vectors()
        problems += check_bundles(*bundles, schemas)
        profile = profile_vectors()
        problems += check_profile(*profile)
    except CddlError as e:
        print(f"schemas: {e}", file=sys.stderr)
        return 1
    checking = "--check" in argv
    outputs = {name: render(name, rtype, valid, invalid) for name, (rtype, valid, invalid) in files.items()}
    outputs["promotion-bundle"] = render_bundles(*bundles)
    outputs["cbor-profile"] = render_profile(*profile)
    for name, text_ in outputs.items():
        path = HERE / f"{name}.json"
        if checking:
            if not path.exists() or path.read_text() != text_:
                problems.append(f"{path.name}: differs from the generator's output")
        else:
            path.write_text(text_)
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        return 1
    print(f"{'checked' if checking else 'wrote'} {len(outputs)} vector files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
