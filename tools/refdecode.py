#!/usr/bin/env python3
"""Reference decoder for the shared records: cross-checks the golden vectors.

    python3 -I tools/refdecode.py [VECTOR_DIR]

It exits 0 only if it decodes every golden vector to the fields the vector
states, accepts every valid one, and rejects every invalid one with the
stated error code. `make verify` runs it in the toolchain image.

The rules are those of docs/PROTOCOL.md. This file imports no Go code and
nothing from tests/fixtures/vectors/generate.py. It uses only the Python
standard library, hashlib for SHA-256 and the openssl program for Ed25519
verification (a PROVISIONAL choice, docs/requests/T-222.md). Nothing
cryptographic is implemented here.

It checks published test vectors. It is not a verifier for appliance data:
it has no policy, clock, replay or configured size limit.
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import NamedTuple

VECTORS = pathlib.Path(__file__).resolve().parent.parent / "tests/fixtures/vectors"
# By full path, so that nothing earlier in PATH stands in for it.
OPENSSL = "/usr/bin/openssl"

CEILING = 67108864       # parser ceiling
MAX_TIME = 253402300799  # 9999-12-31T23:59:59Z
MAX_DEPTH = 8

(AUTHORIZATION, PROVENANCE, MANIFEST, PACKAGE, SUBMISSION, GATEWAY_RECEIPT,
 COLLECTION_RECEIPT, PROMOTION, AUDIT_EVENT, APPLIANCE, SEALED) = range(1, 12)

# Vector file name (and schema name) to record type.
RECORD_FILES = {
    "authorization": AUTHORIZATION, "provenance": PROVENANCE, "manifest": MANIFEST,
    "package": PACKAGE, "submission": SUBMISSION, "gateway-receipt": GATEWAY_RECEIPT,
    "collection-receipt": COLLECTION_RECEIPT, "promotion": PROMOTION,
    "audit-event": AUDIT_EVENT, "appliance": APPLIANCE, "sealed": SEALED,
}
BUNDLE_FILE, PROFILE_FILE = "promotion-bundle", "cbor-profile"

SIZE_LIMIT = {t: 1024 for t in RECORD_FILES.values()}
SIZE_LIMIT.update({PACKAGE: CEILING, SEALED: CEILING, APPLIANCE: 65536})

# The key purposes that may sign each signed record.
SIGNERS = {
    AUTHORIZATION: ("authorization-signing",),
    MANIFEST: ("manifest-signing",),
    COLLECTION_RECEIPT: ("receipt-signing-high", "receipt-signing-low"),
    PROMOTION: ("promotion-signing",),
}

CODES = frozenset((
    "TOO_LARGE", "MALFORMED", "NON_CANONICAL", "ENVELOPE", "UNTRUSTED_KEY",
    "BAD_SIGNATURE", "WRONG_RECORD", "UNSUPPORTED_VERSION", "UNKNOWN_FIELD",
    "MISSING_FIELD", "BAD_VALUE", "INCONSISTENT", "ISSUER_MISMATCH",
    "BUNDLE_MISMATCH", "NOT_ELIGIBLE"))

# Every encoding of an Ed25519 point of small order, sign bit clear. Under such
# a key a signature made with no private key verifies, and openssl accepts it,
# so a trust list that holds one is refused.
SMALL_ORDER = frozenset((
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))

# RFC 8032 section 7.1, TEST 2: the known answer openssl must give first.
KAT_PUBLIC = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
KAT_MESSAGE = bytes.fromhex("72")
KAT_SIGNATURE = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")


class Rejected(Exception):
    """The decoder rejects the bytes, with one of the contract's error codes."""

    def __init__(self, code, why):
        super().__init__(f"{code}: {why}")
        self.code = code


class ToolError(Exception):
    """The check could not be made. Never the same as a rejection."""


class BadFile(Exception):
    """A vector file, or the notation in it, is not in the expected form."""


# ---------------------------------------------------------------- CBOR
# A decoded item is an int, bytes, str, list, Map, Tag or Other.


class Map(NamedTuple):
    pairs: tuple  # ((key, value), ...)

    def get(self, key):
        """The value under an integer key, or None."""
        return next((v for k, v in self.pairs if type(k) is int and k == key), None)


class Tag(NamedTuple):
    number: int
    value: object


class Other(NamedTuple):
    """A simple value or float: well formed, and never allowed."""

    initial: int
    argument: int


def parse(data):
    """Step 2: read exactly one well-formed item. Returns it, and whether it
    holds anything the profile forbids (which step 3 rejects)."""
    pos, outside = 0, False

    def malformed(why):
        raise Rejected("MALFORMED", why)

    def take(n):
        nonlocal pos
        if n > len(data) - pos:
            malformed("truncated")
        pos += n
        return data[pos - n:pos]

    def argument(info):
        if info < 24:
            return info
        if info > 27:
            malformed(f"additional information {info}")
        return int.from_bytes(take(1 << (info - 24)), "big")

    def at_break():
        nonlocal pos
        if pos >= len(data):
            malformed("truncated")
        if data[pos] != 0xFF:
            return False
        pos += 1
        return True

    def string(major, n):
        raw = take(n)
        if major == 2:
            return raw
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            malformed("text is not UTF-8")

    def item(depth):
        """One item that has depth arrays, maps and tags around it."""
        nonlocal outside
        initial = take(1)[0]
        major, info = initial >> 5, initial & 31
        if major in (4, 5, 6) and depth >= MAX_DEPTH:
            malformed(f"more than {MAX_DEPTH} levels")
        if major == 7:
            value = argument(info)  # 31, a break out of place, is rejected here
            if info == 24 and value < 32:
                malformed("simple value in two bytes")
            outside = True
            return Other(initial, value)
        if info == 31:
            if major not in (2, 3, 4, 5):
                malformed("indefinite length on a type that has none")
            outside = True
            return indefinite(major, depth)
        n = argument(info)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major in (2, 3):
            return string(major, n)
        if major == 4:
            return [item(depth + 1) for _ in range(n)]
        if major == 5:
            return Map(tuple((item(depth + 1), item(depth + 1)) for _ in range(n)))
        if n != 18:
            outside = True
        return Tag(n, item(depth + 1))

    def indefinite(major, depth):
        parts = []
        if major in (2, 3):
            while not at_break():
                initial = take(1)[0]
                if initial >> 5 != major:
                    malformed("chunk of another type")
                # Each text chunk is UTF-8 on its own (RFC 8949 section 3.2.3).
                parts.append(string(major, argument(initial & 31)))
            return (b"" if major == 2 else "").join(parts)
        while not at_break():
            if major == 4:
                parts.append(item(depth + 1))
            else:
                # A break in place of the value is rejected by item().
                parts.append((item(depth + 1), item(depth + 1)))
        return parts if major == 4 else Map(tuple(parts))

    value = item(0)
    if pos != len(data):
        malformed("bytes after the item")
    return value, outside


def head(major, n):
    if not 0 <= n < 1 << 64:
        raise ValueError("integer out of CBOR's range")
    if n < 24:
        return bytes([major << 5 | n])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | info]) + n.to_bytes(width, "big")


def sorted_pairs(pairs):
    """Map pairs in deterministic key order. Raises ValueError on a duplicate."""
    keyed = sorted(((encode(k), k, v) for k, v in pairs), key=lambda p: p[0])
    if any(a[0] == b[0] for a, b in zip(keyed, keyed[1:])):
        raise ValueError("duplicate map key")
    return keyed


def encode(value):
    """The deterministic encoding of an item of the profile's types."""
    if type(value) is int:
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if type(value) is bytes:
        return head(2, len(value)) + value
    if type(value) is str:
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if type(value) is list:
        return head(4, len(value)) + b"".join(encode(x) for x in value)
    if type(value) is Map:
        keyed = sorted_pairs(value.pairs)
        return head(5, len(keyed)) + b"".join(k + encode(v) for k, _, v in keyed)
    if type(value) is Tag:
        return head(6, value.number) + encode(value.value)
    raise ValueError(f"{type(value).__name__} is not in the profile")


def decode_item(data):
    """Steps 2 and 3: one well-formed item in the deterministic profile."""
    value, outside = parse(data)
    if outside:
        raise Rejected("NON_CANONICAL", "item or length form outside the profile")
    try:
        again = encode(value)
    except ValueError as e:
        raise Rejected("NON_CANONICAL", str(e)) from None
    if again != data:
        raise Rejected("NON_CANONICAL", "not the deterministic encoding")
    return value


# ---------------------------------------------------------------- signatures


class Key(NamedTuple):
    appliance_id: str
    purpose: str
    kid: bytes
    public_key: bytes


def key_id(public_key):
    return hashlib.sha256(public_key).digest()[:16]


def ed25519_verifies(public_key, message, signature):
    """Ask openssl. True or False only for its two plain answers; anything
    else, a missing program included, is a ToolError."""
    if len(public_key) != 32 or len(signature) != 64 or not message:
        raise ToolError("openssl needs a 32-byte key, a 64-byte signature and a message")
    with tempfile.TemporaryDirectory() as tmp:
        files = {"key": bytes.fromhex("302a300506032b6570032100") + public_key,  # RFC 8410
                 "message": message, "signature": signature}
        for name, content in files.items():
            (pathlib.Path(tmp) / name).write_bytes(content)
        try:
            run = subprocess.run(
                [OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", "key",
                 "-rawin", "-in", "message", "-sigfile", "signature"],
                cwd=tmp, env={"OPENSSL_CONF": "/dev/null"}, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ToolError(f"cannot run {OPENSSL}: {e}") from e
    if run.returncode == 0 and run.stdout == b"Signature Verified Successfully\n":
        return True
    if run.returncode == 1 and run.stdout == b"Signature Verification Failure\n":
        return False
    raise ToolError(f"openssl gave no answer: exit {run.returncode}, "
                    f"{(run.stdout + run.stderr)[:300]!r}")


def check_openssl():
    """The known answer, both ways, before any vector is judged by openssl."""
    if not ed25519_verifies(KAT_PUBLIC, KAT_MESSAGE, KAT_SIGNATURE):
        raise ToolError("openssl rejects the RFC 8032 test signature")
    if ed25519_verifies(KAT_PUBLIC, b"\x73", KAT_SIGNATURE):
        raise ToolError("openssl accepts the RFC 8032 signature over another message")


# ---------------------------------------------------------------- fields
# A check takes (value, trust) and returns the field's decoded value.


def bad(why):
    raise Rejected("BAD_VALUE", why)


def inconsistent(condition, why):
    if condition:
        raise Rejected("INCONSISTENT", why)


def uint(low, high):
    def check(v, trust):
        return v if type(v) is int and low <= v <= high else bad(f"not an integer {low}..{high}")
    return check


def byte_string(low, high):
    def check(v, trust):
        return v if type(v) is bytes and low <= len(v) <= high else bad(f"not {low}..{high} bytes")
    return check


def matching(regex):
    def check(v, trust):
        return v if type(v) is str and re.fullmatch(regex, v) else bad(f"does not match {regex}")
    return check


def one_of(*names):
    def check(v, trust):
        return v if type(v) is str and v in names else bad(f"not one of {', '.join(names)}")
    return check


def text_128(v, trust):
    if type(v) is not str or not 1 <= len(v.encode("utf-8")) <= 128:
        bad("not 1 to 128 bytes of text")
    if re.search("[\x00-\x1f\x7f-\x9f]", v):
        bad("control character")
    return v


def uuid7(v, trust):
    if type(v) is not bytes or len(v) != 16 or v[6] >> 4 != 7 or v[8] >> 6 != 0b10:
        bad("not a UUIDv7")
    return v


def recipients(v, trust):
    return v if v in (["HIGH"], ["LOW"], ["HIGH", "LOW"]) else bad("not a recipient list")


def entries(spec, rules, most):
    def check(v, trust):
        if type(v) is not list or len(v) > most:
            bad(f"not an array of at most {most} entries")
        out = []
        for entry in v:
            if type(entry) is not Map:
                bad("entry is not a map")
            fields = check_fields(entry, spec, trust)
            rules(fields)
            out.append(fields)
        return out
    return check


def embedded_provenance(v, trust):
    check_size(v, PROVENANCE)
    return check_record(v, PROVENANCE, trust)


def embedded_signed(rtype):
    def check(v, trust):
        if type(v) is not Tag or v.number != 18:
            raise Rejected("ENVELOPE", "field does not hold a signed record")
        check_size(v, rtype)
        return verify_signed(v, rtype, trust)
    return check


def check_size(value, rtype):
    """Step 1 for an embedded record, whose bytes are its deterministic encoding."""
    if len(encode(value)) > SIZE_LIMIT[rtype]:
        raise Rejected("TOO_LARGE", f"embedded record above {SIZE_LIMIT[rtype]} bytes")


time_ = uint(0, MAX_TIME)
size = uint(1, CEILING)
digest = byte_string(32, 32)
route = one_of("HIGH", "LOW")
appliance_id = matching(r"[a-z][a-z0-9-]{0,31}")
operator_id = matching(r"[a-z0-9][a-z0-9._-]{0,31}")
reason_code = matching(r"[A-Z][A-Z0-9_]{0,47}")

# purpose -> algorithm (PROTOCOL.md, section 10)
ALGORITHMS = dict.fromkeys(("authorization-signing", "manifest-signing", "receipt-signing-high",
                            "receipt-signing-low", "promotion-signing"), "ed25519")
ALGORITHMS.update(dict.fromkeys(("recipient-high", "recipient-low"), "x25519"))

# role -> (purposes of its own keys, purposes it may trust)
ROLES = {
    "CONTROL": ({"authorization-signing"}, {"receipt-signing-high", "receipt-signing-low"}),
    "SOURCE": ({"manifest-signing"},
               {"authorization-signing", "recipient-high", "recipient-low"}),
    "HIGH-GATEWAY": (set(), {"manifest-signing"}),
    "LOW-GATEWAY": (set(), {"manifest-signing"}),
    "HIGH-DROP": ({"receipt-signing-high"},
                  {"manifest-signing", "receipt-signing-low", "promotion-signing"}),
    "LOW-DROP": ({"receipt-signing-low", "promotion-signing"}, {"manifest-signing"}),
}

EVENTS = """
    AUTHORIZATION_CREATED LABEL_PRINTED AUTHORIZATION_VALIDATED DATA_ASSOCIATED
    SOURCE_PROCESSING_COMPLETE PACKAGE_ENCRYPTED CDS_SUBMITTED LOCAL_TRANSMISSION_COMPLETE
    GATEWAY_RECEIVED CLOUD_RECEIVED CIPHERTEXT_INTEGRITY_VERIFIED LOW_PROMOTION_PENDING
    LOW_PROMOTION_VALIDATED HIGH_COLLECTION_VERIFIED ACCOUNTABILITY_COMPLETE
    AUTHORIZATION_EXPIRED AUTHORIZATION_REJECTED WRONG_ROUTE DUPLICATE INCOMPLETE QUARANTINED
    DELIVERY_PENDING PROMOTION_FAILED RECEIPT_INVALID TRANSFER_FAILED
""".split()


def key_entry_rules(purpose, alg, kid, public_key):
    def rules(e):
        inconsistent(ALGORITHMS[e[purpose]] != e[alg], "algorithm does not match purpose")
        inconsistent(key_id(e[public_key]) != e[kid], "kid is not derived from the public key")
    return rules


# A field spec maps key -> (check, required).
def required(check):
    return (check, True)


def optional(check):
    return (check, False)


KEY_FIELDS = {1: required(one_of(*ALGORITHMS)), 2: required(one_of("ed25519", "x25519")),
              3: required(byte_string(16, 16)), 4: required(byte_string(32, 32))}
TRUST_FIELDS = {1: required(appliance_id),
                **{k + 1: spec for k, spec in KEY_FIELDS.items()}}


def authorization_rules(m):
    inconsistent(m[5] <= m[4], "expires_at is not after issued_at")


def manifest_rules(m):
    inconsistent(m[4] not in m[9], "recipients do not contain the route")
    inconsistent(m[4] == "HIGH" and m[9] != ["HIGH"], "HIGH encrypted to another recipient")


def package_rules(m):
    inconsistent(len(m[3]) != m[2][8], "ciphertext length is not ciphertext_size")
    inconsistent(hashlib.sha256(m[3]).digest() != m[2][7], "ciphertext digest differs")


def sealed_rules(m):
    inconsistent(hashlib.sha256(m[4]).digest() != m[3], "content digest differs")


def submission_rules(m):
    inconsistent(m[5] != "route-" + m[4].lower(), "flow does not match route")
    inconsistent(11 in m and m[10] != "TRANSFER_FAILED", "reason without TRANSFER_FAILED")


def gateway_rules(m):
    inconsistent(m[8] != "QUARANTINED" and 9 not in m, "manifest_digest is missing")
    inconsistent(10 in m and m[8] not in ("WRONG_ROUTE", "QUARANTINED"), "reason not allowed")


def collection_rules(m):
    collection, ingest, original = m[4], m[5], m[6]
    inconsistent(collection == "LOW" and (ingest, original) != ("DIRECT", "LOW"),
                 "a LOW collection is a direct LOW transfer")
    inconsistent(ingest == "DIRECT" and original != collection, "direct from another route")
    inconsistent(ingest == "PROMOTED" and original != "LOW", "promoted but not originally LOW")
    inconsistent((ingest == "PROMOTED") != (12 in m), "promotion_digest exactly when PROMOTED")
    inconsistent(13 in m and m[11] != "QUARANTINED", "reason without QUARANTINED")


def promotion_rules(m):
    inconsistent(m[3] == m[4], "promoter is the destination")
    inconsistent(m[5] == "MANUAL" and 10 not in m, "MANUAL without approver")
    inconsistent(m[5] == "AUTOMATIC" and 10 in m, "AUTOMATIC with approver")


def audit_rules(m):
    authenticated = m[7] == "AUTHENTICATED"
    inconsistent(m[6] in ("HIGH_COLLECTION_VERIFIED", "ACCOUNTABILITY_COMPLETE")
                 and not authenticated, "event must be AUTHENTICATED")
    inconsistent(authenticated and 8 not in m, "AUTHENTICATED without transfer_id")
    inconsistent(authenticated != (9 in m), "evidence_digest exactly when AUTHENTICATED")


def appliance_rules(m):
    own, trusted = ROLES[m[3]]
    for listed, purpose, kid, allowed in ((m[6], 1, 3, own), (m[7], 2, 4, trusted)):
        inconsistent(any(e[purpose] not in allowed for e in listed), "purpose not for this role")
        inconsistent(len({(e[purpose], e[kid]) for e in listed}) != len(listed),
                     "duplicate purpose and kid")


# record type -> (fields from key 2 up, cross-field rules)
RECORDS = {
    AUTHORIZATION: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(time_), 5: required(time_),
        6: required(route), 7: required(embedded_provenance), 8: optional(operator_id),
    }, authorization_rules),
    PROVENANCE: ({
        2: required(text_128), 3: required(text_128), 4: required(time_),
        5: required(text_128), 6: required(text_128),
    }, None),
    MANIFEST: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(route), 5: required(digest),
        6: required(time_), 7: required(digest), 8: required(size), 9: required(recipients),
    }, manifest_rules),
    PACKAGE: ({
        2: required(embedded_signed(MANIFEST)), 3: required(byte_string(1, CEILING)),
    }, package_rules),
    SUBMISSION: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(route),
        5: required(one_of("route-high", "route-low")), 6: required(digest), 7: required(size),
        8: required(time_), 9: required(uint(1, 16)),
        10: required(one_of("CDS_SUBMITTED", "TRANSFER_FAILED")), 11: optional(reason_code),
    }, submission_rules),
    GATEWAY_RECEIPT: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(route), 5: required(digest),
        6: required(size), 7: required(time_),
        8: required(one_of("GATEWAY_RECEIVED", "WRONG_ROUTE", "DUPLICATE", "QUARANTINED")),
        9: optional(digest), 10: optional(reason_code),
    }, gateway_rules),
    COLLECTION_RECEIPT: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(route),
        5: required(one_of("DIRECT", "PROMOTED")), 6: required(route), 7: required(digest),
        8: required(digest), 9: required(digest), 10: required(time_),
        11: required(one_of("COLLECTED", "DUPLICATE", "QUARANTINED")), 12: optional(digest),
        13: optional(reason_code),
    }, collection_rules),
    PROMOTION: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(appliance_id),
        5: required(one_of("AUTOMATIC", "MANUAL", "SELECTIVE")), 6: required(time_),
        7: required(digest), 8: required(digest), 9: required(digest),
        10: optional(operator_id),
    }, promotion_rules),
    AUDIT_EVENT: ({
        2: required(uuid7), 3: required(appliance_id), 4: required(uint(0, 2**53 - 1)),
        5: required(time_), 6: required(one_of(*EVENTS)),
        7: required(one_of("LOCAL", "AUTHENTICATED")), 8: optional(uuid7), 9: optional(digest),
        10: optional(reason_code),
    }, audit_rules),
    APPLIANCE: ({
        2: required(appliance_id), 3: required(one_of(*ROLES)),
        4: required(one_of("development", "test", "production")), 5: required(size),
        6: required(entries(KEY_FIELDS, key_entry_rules(1, 2, 3, 4), 16)),
        7: required(entries(TRUST_FIELDS, key_entry_rules(2, 3, 4, 5), 64)),
        8: required(time_),
    }, appliance_rules),
    SEALED: ({
        2: required(embedded_signed(AUTHORIZATION)), 3: required(digest),
        4: required(byte_string(1, CEILING)),
    }, sealed_rules),
}


def check_fields(m, spec, trust):
    """Steps 10 to 12 for one map. Returns {key: decoded value}."""
    found = {}
    for k, v in m.pairs:
        if type(k) is not int or k not in spec:
            raise Rejected("UNKNOWN_FIELD", f"key {k!r}")
        found[k] = v
    for k, (_, needed) in spec.items():
        if needed and k not in found:
            raise Rejected("MISSING_FIELD", f"key {k}")
    return {k: spec[k][0](found[k], trust) for k in sorted(found)}


def check_record(value, rtype, trust):
    """Steps 8 to 13. Returns {key: decoded value}."""
    if type(value) is not Map or value.get(0) != rtype:
        raise Rejected("WRONG_RECORD", f"not a map of record type {rtype}")
    if value.get(1) != 1:
        raise Rejected("UNSUPPORTED_VERSION", "schema version is not 1")
    spec, rules = RECORDS[rtype]
    # Keys 0 and 1 are checked above.
    header = {k: required(lambda v, trust: v) for k in (0, 1)}
    fields = check_fields(value, {**header, **spec}, trust)
    if rules:
        rules(fields)
    return fields


def verify_signed(value, rtype, trust):
    """Steps 4 to 14. Returns the payload's {key: decoded value}."""
    if not (type(value) is Tag and value.number == 18 and type(value.value) is list
            and len(value.value) == 4):
        raise Rejected("ENVELOPE", "not a tagged four-item array")
    protected, unprotected, payload, signature = value.value
    if not (type(protected) is bytes and type(payload) is bytes and type(signature) is bytes):
        raise Rejected("ENVELOPE", "protected, payload and signature are byte strings")
    if unprotected != Map(()):
        raise Rejected("ENVELOPE", "unprotected header is not the empty map")
    if len(signature) != 64:
        raise Rejected("ENVELOPE", "signature is not 64 bytes")
    kid = protected[-16:]
    if len(kid) != 16 or protected != encode(Map(((1, -8), (4, kid)))):
        raise Rejected("ENVELOPE", "protected header is not exactly {1: -8, 4: kid}")
    keys = [k for k in trust if k.kid == kid and k.purpose in SIGNERS[rtype]]
    if len(keys) != 1:
        raise Rejected("UNTRUSTED_KEY", f"{len(keys)} trusted keys for this kid and record")
    key = keys[0]
    signed_bytes = encode(["Signature1", protected, b"", payload])
    if not ed25519_verifies(key.public_key, signed_bytes, signature):
        raise Rejected("BAD_SIGNATURE", "signature does not verify")
    fields = check_record(decode_item(payload), rtype, trust)
    if fields[3] != key.appliance_id:
        raise Rejected("ISSUER_MISMATCH", "the record names another appliance")
    if rtype == COLLECTION_RECEIPT and key.purpose != "receipt-signing-" + fields[4].lower():
        raise Rejected("ISSUER_MISMATCH", "the key's purpose is for the other collection")
    return fields


class Decoded(NamedTuple):
    item: object  # the whole item
    fields: dict  # the record's (a signed record's payload's) decoded fields


def decode(data, rtype, trust=()):
    """Every step for one record. Raises Rejected with the first failing step."""
    if len(data) > SIZE_LIMIT[rtype]:
        raise Rejected("TOO_LARGE", f"{len(data)} bytes, limit {SIZE_LIMIT[rtype]}")
    item = decode_item(data)
    check = verify_signed if rtype in SIGNERS else check_record
    return Decoded(item, check(item, rtype, trust))


def mismatch(condition, why):
    if condition:
        raise Rejected("BUNDLE_MISMATCH", why)


def check_bundle(package, low_receipt, promotion, local_appliance, trust):
    """The promotion bundle checks, P1 to P9 (PROTOCOL.md, section 8a)."""
    pkg = decode(package, PACKAGE, trust)                                  # P1
    receipt = decode(low_receipt, COLLECTION_RECEIPT, trust).fields        # P2
    promo = decode(promotion, PROMOTION, trust).fields                     # P3
    manifest = pkg.fields[2]
    manifest_digest = hashlib.sha256(encode(pkg.item.get(2))).digest()
    mismatch(manifest[4] != "LOW", "P4: the manifest's route is not LOW")
    mismatch(receipt[4] != "LOW", "P5: the receipt is not a LOW collection")
    mismatch(promo[4] != local_appliance, "P6: addressed to another appliance")
    mismatch(not manifest[2] == receipt[2] == promo[2], "P7: transfer ids differ")
    mismatch(promo[3] != receipt[3], "P7: the promoter is not the receiver")
    mismatch(receipt[8] != manifest_digest, "P8: receipt manifest_digest")
    mismatch(promo[8] != manifest_digest, "P8: promotion manifest_digest")
    mismatch(receipt[7] != manifest[5], "P8: receipt authorization_digest")
    mismatch(promo[7] != manifest[5], "P8: promotion authorization_digest")
    mismatch(receipt[9] != manifest[7], "P8: receipt ciphertext_digest")
    mismatch(promo[9] != hashlib.sha256(low_receipt).digest(), "P8: low_receipt_digest")
    if receipt[11] == "QUARANTINED":                                       # P9
        raise Rejected("NOT_ELIGIBLE", "P9: the LOW collection was quarantined")


# ---------------------------------------------------------------- diagnostic notation

DIAG_TOKEN = re.compile(r"""\s*(?:
      (?P<bytes>h'(?:[0-9a-f]{2})*')
    | (?P<text>"(?:[^"\\\x00-\x1f]|\\.)*")
    | (?P<int>-?(?:0|[1-9][0-9]*))
    | (?P<mark>[\[\]{}(),:])
    )""", re.VERBOSE)


def parse_diag(text):
    """The item a vector's diagnostic notation (RFC 8949 section 8) writes, in
    the form decode_item returns. Only the profile's types are read."""
    if type(text) is not str:
        raise BadFile("diagnostic notation is not a string")
    tokens, pos, end = [], 0, len(text.rstrip())
    while pos < end:
        m = DIAG_TOKEN.match(text, pos)
        if not m:
            raise BadFile(f"diagnostic notation: cannot read at character {pos}")
        tokens.append((m.lastgroup, m.group(m.lastgroup)))
        pos = m.end()
    tokens.reverse()

    def take(mark=None):
        if not tokens or (mark and tokens[-1] != ("mark", mark)):
            raise BadFile(f"diagnostic notation: expected {mark or 'more'}")
        return tokens.pop()

    def sequence(close, read):
        out = []
        while not tokens or tokens[-1] != ("mark", close):
            if out:
                take(",")
            out.append(read())
        take(close)
        return out

    def item(depth):
        kind, word = take()
        if kind == "bytes":
            return bytes.fromhex(word[2:-1])
        if kind == "text":
            try:
                value = json.loads(word)
                value.encode("utf-8")
            except ValueError as e:
                raise BadFile(f"diagnostic notation: bad text string: {e}") from None
            return value
        tagged = kind == "int" and tokens and tokens[-1] == ("mark", "(")
        if kind == "int" and not tagged:
            if len(word) > 21 or not -(1 << 64) <= int(word) < 1 << 64:
                raise BadFile("diagnostic notation: integer out of range")
            return int(word)
        if depth >= MAX_DEPTH:
            raise BadFile("diagnostic notation: too deep")
        if tagged:
            if word.startswith("-") or len(word) > 20 or int(word) >= 1 << 64:
                raise BadFile("diagnostic notation: bad tag number")
            take("(")
            value = Tag(int(word), item(depth + 1))
            take(")")
            return value
        if word == "[":
            return sequence("]", lambda: item(depth + 1))
        if word == "{":
            def pair():
                key = item(depth + 1)
                take(":")
                return key, item(depth + 1)
            try:
                keyed = sorted_pairs(sequence("}", pair))
            except ValueError as e:
                raise BadFile(f"diagnostic notation: {e}") from None
            return Map(tuple((k, v) for _, k, v in keyed))
        raise BadFile(f"diagnostic notation: unexpected {word!r}")

    value = item(0)
    if tokens:
        raise BadFile("diagnostic notation: text after the item")
    return value


# ---------------------------------------------------------------- vector files


def unique_object(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise BadFile("a JSON object repeats a key")
    return out


def load(path):
    def constant(name):
        raise BadFile(f"{name} is not JSON")
    try:
        return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=constant)
    except (OSError, ValueError, RecursionError) as e:
        raise BadFile(f"cannot read: {e}") from None


def members(obj, needed, allowed=()):
    """obj is an object with every needed key and no key beyond needed and allowed."""
    if type(obj) is not dict:
        raise BadFile("expected a JSON object")
    missing, extra = set(needed) - set(obj), set(obj) - set(needed) - set(allowed)
    if missing or extra:
        raise BadFile(f"keys missing {sorted(missing)}, not expected {sorted(extra)}")
    return obj


def unhex(text):
    if type(text) is not str or not re.fullmatch("(?:[0-9a-f]{2})*", text):
        raise BadFile("not a lowercase hex string")
    return bytes.fromhex(text)


def load_trust(listed):
    if type(listed) is not list or not listed:
        raise BadFile("trust is not a non-empty array")
    keys = []
    for entry in listed:
        members(entry, ("appliance_id", "purpose", "kid", "public_key"))
        key = Key(entry["appliance_id"], entry["purpose"], unhex(entry["kid"]),
                  unhex(entry["public_key"]))
        if type(key.appliance_id) is not str or key.purpose not in (
                p for purposes in SIGNERS.values() for p in purposes):
            raise BadFile("trust: not an appliance with a signing purpose")
        if len(key.public_key) != 32 or key.kid != key_id(key.public_key):
            raise BadFile("trust: kid is not derived from a 32-byte public key")
        if (key.public_key[:31] + bytes([key.public_key[31] & 0x7F])).hex() in SMALL_ORDER:
            raise BadFile("trust: public key of small order")
        keys.append(key)
    if len({k.kid for k in keys}) != len(keys):
        raise BadFile("trust: a kid is listed twice")
    return tuple(keys)


def rejection(call):
    """The code call() is rejected with, and why; (None, None) if accepted."""
    try:
        call()
    except Rejected as e:
        return e.code, str(e)
    return None, None


def same_fields(data, vector, name):
    """The bytes decode to the item the vector writes under name."""
    got, want = decode_item(data), parse_diag(vector[name])
    if got != want:
        raise BadFile(f"{name} differs from the decoded bytes")


def record_checker(name, doc):
    rtype = RECORD_FILES[name]
    signed = rtype in SIGNERS
    with_trust = signed or rtype in (PACKAGE, SEALED)
    members(doc, ("record", "record_type", "schema_version", "schema", "spec", "signed", "note",
                  "valid", "invalid") + (("trust",) if with_trust else ()))
    header = (doc["record_type"], doc["schema_version"], doc["signed"], doc["schema"])
    expected = (rtype, 1, signed, f"schemas/{name}.cddl")
    if header != expected or [type(x) for x in header] != [type(x) for x in expected]:
        raise BadFile(f"header says {header}, expected {expected}")
    trust = load_trust(doc["trust"]) if with_trust else ()

    def valid(v):
        members(v, ("name", "description", "hex", "sha256", "diag")
                + (("payload_diag",) if signed else ()))
        data = unhex(v["hex"])
        if hashlib.sha256(data).hexdigest() != v["sha256"]:
            raise BadFile("sha256 differs from the bytes")
        record = decode(data, rtype, trust)
        same_fields(data, v, "diag")
        if signed:
            same_fields(record.item.value[2], v, "payload_diag")

    def invalid(v):
        members(v, ("name", "description", "hex", "error"), ("diag",))
        data = unhex(v["hex"])
        expect_rejection(v, lambda: decode(data, rtype, trust))
        # A vector has diag exactly when its bytes decode (steps 2 and 3).
        decodes = rejection(lambda: decode_item(data))[0] is None
        if decodes != ("diag" in v):
            raise BadFile("bytes decode but there is no diag" if decodes
                          else "has a diag but the bytes do not decode")
        if decodes:
            same_fields(data, v, "diag")

    return valid, invalid, 3


def expect_rejection(vector, call):
    if vector["error"] not in tuple(CODES):
        raise BadFile(f"unknown error code {vector['error']!r}")
    code, why = rejection(call)
    if code is None:
        raise BadFile(f"expected {vector['error']}, but it is accepted")
    if code != vector["error"]:
        raise BadFile(f"expected {vector['error']}, got {why}")


def bundle_checker(name, doc):
    members(doc, ("record", "schema", "parts", "spec", "note", "trust", "valid", "invalid"))
    trust = load_trust(doc["trust"])
    parts = ("name", "description", "local_appliance", "package", "low_receipt", "promotion")

    def call(v):
        if type(v["local_appliance"]) is not str:
            raise BadFile("local_appliance is not a string")
        data = [unhex(v[k]) for k in ("package", "low_receipt", "promotion")]
        return lambda: check_bundle(*data, v["local_appliance"], trust)

    def valid(v):
        call(members(v, parts))()

    def invalid(v):
        expect_rejection(v, call(members(v, parts + ("error",))))

    return valid, invalid, 3


def profile_checker(name, doc):
    """Items that are not records: steps 1 to 3 only, under the parser ceiling."""
    members(doc, ("record", "schema", "spec", "note", "valid", "invalid"))

    def limited(data):
        if len(data) > CEILING:
            raise Rejected("TOO_LARGE", "above the parser ceiling")
        decode_item(data)

    def valid(v):
        members(v, ("name", "description", "hex", "diag"))
        data = unhex(v["hex"])
        limited(data)
        same_fields(data, v, "diag")

    def invalid(v):
        members(v, ("name", "description", "hex", "error"))
        data = unhex(v["hex"])
        expect_rejection(v, lambda: limited(data))

    return valid, invalid, 1


CHECKERS = {**dict.fromkeys(RECORD_FILES, record_checker),
            BUNDLE_FILE: bundle_checker, PROFILE_FILE: profile_checker}


def check_file(path):
    """Returns (number of vectors checked, disagreements)."""
    name, problems, count = path.stem, [], 0
    try:
        doc = load(path)
        if type(doc) is not dict:
            raise BadFile("not a JSON object")
        valid, invalid, least = CHECKERS[name](name, doc)
        names = set()
        for group, check in (("valid", valid), ("invalid", invalid)):
            vectors = doc[group]
            if type(vectors) is not list or len(vectors) < least:
                raise BadFile(f"{group}: fewer than {least} vectors")
            for i, v in enumerate(vectors):
                count += 1
                label = f"{group}[{i}]"
                try:
                    if type(v) is not dict or type(v.get("name")) is not str:
                        raise BadFile("a vector needs a name")
                    label = v["name"]
                    if label in names:
                        raise BadFile("name used twice")
                    names.add(label)
                    check(v)
                except (BadFile, Rejected) as e:
                    problems.append(f"{path.name}: {group} {label!r}: {e}")
    except BadFile as e:
        problems.append(f"{path.name}: {e}")
    return count, problems


def check_directory(directory):
    """Returns (number of vectors checked, disagreements) for every vector file.
    The files must be exactly the ones this decoder knows."""
    found = {p.name for p in directory.iterdir() if p.suffix.lower() == ".json"}
    expected = {f"{name}.json" for name in CHECKERS}
    problems = [f"{n}: expected vector file is missing" for n in sorted(expected - found)]
    problems += [f"{n}: no rule for this vector file" for n in sorted(found - expected)]
    count = 0
    for name in sorted(expected & found):
        checked, more = check_file(directory / name)
        count += checked
        problems += more
    return count, problems


def main(argv):
    if len(argv) > 2:
        print(__doc__, file=sys.stderr)
        return 2
    directory = pathlib.Path(argv[1]) if len(argv) == 2 else VECTORS
    try:
        check_openssl()
        count, problems = check_directory(directory)
    except (ToolError, OSError) as e:
        print(f"refdecode: cannot check: {e}", file=sys.stderr)
        return 1
    for problem in problems:
        print(f"refdecode: {problem}", file=sys.stderr)
    if problems or not count:
        print(f"refdecode: FAIL: {len(problems)} disagreement(s), {count} vector(s) checked",
              file=sys.stderr)
        return 1
    print(f"refdecode: ok: {count} golden vectors in {len(CHECKERS)} files agree")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
