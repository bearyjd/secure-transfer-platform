#!/usr/bin/env python3
"""Tests of refdecode.py, the reference decoder of the golden vectors.

    python3 -I tools/test_refdecode.py

Offline; no third-party packages. Needs the openssl program, which also makes
the signing keys: new ones on every run. Random inputs come from generators
with fixed seeds. `make verify` runs this.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "refdecode.py"
sys.dont_write_bytecode = True  # leave nothing behind in tools/
spec = importlib.util.spec_from_file_location("refdecode", SCRIPT)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

Map, Tag = r.Map, r.Tag


def m(pairs):
    return Map(tuple(pairs.items()))


def sha(data):
    return hashlib.sha256(data).digest()


def hx(text):
    return bytes.fromhex(text)


class Codes(unittest.TestCase):
    def rejects(self, code, call, *args):
        with self.assertRaises(r.Rejected) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code, str(caught.exception))


# ---------------------------------------------------------------- CBOR


class Cbor(Codes):
    def test_malformed(self):
        for text in ("", "18", "19ff", "1a000000", "1b00000000000000", "1c", "1d", "1e", "1f", "3f", "df00",
                     "ff", "81ff", "f8", "f800", "f81f", "fc", "fd", "fe", "f9ff", "fa000000", "41", "5bffffffffffffffff",
                     "9bffffffffffffffff", "bbffffffffffffffff", "61ff", "62c3", "63eda080", "62c080",
                     "5f", "5f00ff", "5f6161ff", "7f4161ff", "5f5fffff", "7f61c261a2ff", "9f", "9f00", "bf00ff",
                     "bf", "8200", "a100", "d2", "0000", "a0ff", "5f0000ff", "7f0000ff",
                     "1c" + "00" * 16, "3d" + "00" * 32, "1e" + "00" * 64):
            with self.subTest(text):
                self.rejects("MALFORMED", r.decode_item, hx(text))

    def test_non_canonical(self):
        for text in ("1800", "1817", "1900ff", "1a0000ffff", "1b00000000ffffffff", "3800", "5800", "780161",
                     "9800", "b800", "d81200", "d9001200", "5fff", "7fff", "7f62c2a2ff", "9fff", "bfff",
                     "a201000000", "a200000000", "a21801000200", "a26161000000", "c000", "d81840",
                     "f4", "f5", "f6", "f7", "e0", "f820", "f8ff", "f90000", "fa00000000", "fb0000000000000000"):
            with self.subTest(text):
                self.rejects("NON_CANONICAL", r.decode_item, hx(text))

    def test_well_formed_indefinite_strings_are_only_non_canonical(self):
        for text in ("5f4161ff", "7f6161ff", "5f40416143616263ff", "7f62c3a963616263ff"):
            self.rejects("NON_CANONICAL", r.decode_item, hx(text))

    def test_the_whole_input_is_well_formed_before_it_is_canonical(self):
        # A float or a long head first, then a truncation or trailing bytes.
        for text in ("82f90000", "821800", "9ff5", "f500", "180000", "82f9000019"):
            with self.subTest(text):
                self.rejects("MALFORMED", r.decode_item, hx(text))

    def test_values(self):
        for text, value in (
                ("00", 0), ("17", 23), ("1818", 24), ("190100", 256), ("1bffffffffffffffff", 2**64 - 1),
                ("20", -1), ("3bffffffffffffffff", -2**64), ("40", b""), ("4161", b"a"), ("60", ""),
                ("62c3a9", "é"), ("80", []), ("8100", [0]), ("a0", Map(())),
                ("a20001616100", Map(((0, 1), ("a", 0)))), ("a1416b01", Map(((b"k", 1),))),
                ("a1810001", Map((([0], 1),))), ("d200", Tag(18, 0))):
            with self.subTest(text):
                self.assertEqual(r.decode_item(hx(text)), value)
                self.assertEqual(r.encode(value), hx(text))

    def test_key_order_is_bytewise_on_the_encoding(self):
        # 10, 100, -1, "z", "aa", [100], [-1] is RFC 8949 section 4.2.1's order.
        good = ["0a", "1864", "20", "617a", "626161", "811864", "8120"]
        encoded = hx("a7" + "".join(k + "00" for k in good))
        self.assertEqual(r.encode(r.decode_item(encoded)), encoded)
        for i in range(len(good) - 1):
            swapped = good[:i] + [good[i + 1], good[i]] + good[i + 2:]
            self.rejects("NON_CANONICAL", r.decode_item,
                         hx("a7" + "".join(k + "00" for k in swapped)))

    def test_depth(self):
        for wrap, inner in (("81", "80"), ("a100", "a0"), ("d2", "80"), ("81", "d200")):
            # inner is one level of its own.
            self.assertIsNotNone(r.decode_item(hx(wrap * 7 + inner)))
            self.rejects("MALFORMED", r.decode_item, hx(wrap * 8 + inner))
        self.assertEqual(r.decode_item(hx("81" * 8 + "00"))[0][0][0][0][0][0][0][0], 0)
        self.rejects("MALFORMED", r.decode_item, hx("81" * 8 + "9fff"))
        self.rejects("MALFORMED", r.decode_item, hx("9f" * 100000))
        self.rejects("MALFORMED", r.decode_item, hx("81" * 100000))
        # Keys and values, and what indefinite items hold, are counted alike.
        for before, after in (("a1", "00"), ("a100", ""), ("bf", "00ff"), ("bf00", "ff"),
                              ("9f", "ff")):
            for inner, code in (("81" * 7 + "00", "ok"), ("81" * 8 + "00", "MALFORMED")):
                data = hx(before + inner + after)
                with self.subTest(data.hex()):
                    if code == "MALFORMED":
                        self.rejects("MALFORMED", r.decode_item, data)
                    elif before.startswith("a"):
                        r.decode_item(data)
                    else:
                        self.rejects("NON_CANONICAL", r.decode_item, data)
        for wrap, last in (("9f", "9f"), ("bf00", "bf")):
            self.rejects("NON_CANONICAL", r.decode_item, hx(wrap * 7 + last + "ff" * 8))
            self.rejects("MALFORMED", r.decode_item, hx(wrap * 8 + last + "ff" * 9))
        # Byte and text strings add no level.
        self.assertIsNotNone(r.decode_item(hx("81" * 8 + "40")))

    def test_encode_refuses_what_it_cannot_write(self):
        for value in (1.5, True, None, 2**64, -2**64 - 1, (1,), r.Other(0xf5, 21),
                      Map(((1, 0), (1, 0)))):
            with self.subTest(repr(value)):
                self.assertRaises(ValueError, r.encode, value)


def random_item(rng, depth=0):
    kind = rng.randrange(7 if depth < 4 else 4)
    if kind == 0:
        return rng.choice((1, -1)) * rng.randrange(1 << rng.choice((3, 8, 16, 32, 63)))
    if kind == 1:
        return rng.randbytes(rng.choice((0, 1, 23, 24, 255, 256)))
    if kind == 2:
        return "".join(rng.choice('a"\\\n é€\U0001f600\x00[]{}:,') for _ in range(rng.randrange(8)))
    if kind == 3:
        return rng.randrange(30)
    if kind == 4:
        return [random_item(rng, depth + 1) for _ in range(rng.randrange(4))]
    if kind == 5:
        pairs = {r.encode(k): (k, random_item(rng, depth + 1))
                 for k in (random_item(rng, 4) for _ in range(rng.randrange(4)))}
        return Map(tuple(pairs[k] for k in sorted(pairs)))
    return Tag(18, random_item(rng, depth + 1))


def mutated(rng, data):
    out = bytearray(data)
    for _ in range(rng.randrange(1, 4)):
        kind, at = rng.randrange(4), rng.randrange(len(out) + 1)
        if kind == 0:
            out.insert(at, rng.randrange(256))
        elif out and kind == 1:
            del out[at % len(out)]
        elif out and kind == 2:
            out[at % len(out)] = rng.randrange(256)
        else:
            del out[at:]
    return bytes(out)


class CborFuzz(unittest.TestCase):
    def accepted_input_is_its_own_encoding(self, data):
        try:
            value = r.decode_item(data)
        except r.Rejected as e:
            self.assertIn(e.code, ("MALFORMED", "NON_CANONICAL"), data.hex())
            return
        self.assertEqual(r.encode(value), data)

    def test_random_bytes(self):
        rng = random.Random(1)
        for _ in range(20000):
            self.accepted_input_is_its_own_encoding(rng.randbytes(rng.randrange(40)))

    def test_random_items_and_their_mutations(self):
        rng = random.Random(2)
        for _ in range(3000):
            value = random_item(rng)
            data = r.encode(value)
            self.assertEqual(r.decode_item(data), value)
            for cut in {0, len(data) // 2, len(data) - 1}:
                self.rejects_truncation(data[:cut])
            for _ in range(4):
                self.accepted_input_is_its_own_encoding(mutated(rng, data))

    def rejects_truncation(self, data):
        with self.assertRaises(r.Rejected) as caught:
            r.decode_item(data)
        self.assertEqual(caught.exception.code, "MALFORMED")


# ---------------------------------------------------------------- diagnostic notation


def diag(value):
    """Writes diagnostic notation, for the tests only."""
    if isinstance(value, Map):
        return "{" + ", ".join(f"{diag(k)}: {diag(v)}" for k, v in value.pairs) + "}"
    if isinstance(value, Tag):
        return f"{value.number}({diag(value.value)})"
    if isinstance(value, list):
        return "[" + ", ".join(map(diag, value)) + "]"
    if isinstance(value, bytes):
        return f"h'{value.hex()}'"
    return json.dumps(value, ensure_ascii=False)


class Diag(unittest.TestCase):
    def test_reads(self):
        self.assertEqual(r.parse_diag(" 18( [h'00ff', {}, \"a\\\"b\\u00e9\", -5] ) "),
                         Tag(18, [b"\x00\xff", Map(()), 'a"bé', -5]))
        # Map keys are compared in canonical order, however they are written.
        self.assertEqual(r.parse_diag("{1: 2, 0: 3}"), Map(((0, 3), (1, 2))))
        self.assertEqual(r.parse_diag("-18446744073709551616"), -2**64)
        self.assertEqual(r.parse_diag("18446744073709551615"), 2**64 - 1)
        self.assertEqual(r.parse_diag("18446744073709551615(0)"), Tag(2**64 - 1, 0))
        seven = "[" * 7 + "]" * 7
        self.assertIsNotNone(r.parse_diag("{" + seven + ": " + seven + "}"))

    def test_types_are_told_apart(self):
        self.assertNotEqual(r.parse_diag('"1"'), r.parse_diag("1"))
        self.assertNotEqual(r.parse_diag("h'61'"), r.parse_diag('"a"'))
        self.assertNotEqual(r.parse_diag("{}"), r.parse_diag("[]"))

    def test_refuses(self):
        for text in ("", " ", "1 2", "[1,]", "[,1]", "[1 2]", "[1", "{1}", "{1: }", "{1: 2,}", "{1 2}",
                     "{1: 2, 1: 3}", "h'0'", "h'AA'", "h'zz'", "1.5", "01", "true", "null", "'a'", '"a',
                     '"\\x"', '"\\ud800"', '"a\nb"', "-1(0)", "18(", "18()", "18(0", "(0)", ")",
                     "[1:2]", "{1,2}", "{1: 2: 3}", "18[0]", "18(0]", "18{0}", "[0)", "{0: 0]",
                     "{" + "[" * 8 + "]" * 8 + ": 0}", "{0: " + "[" * 8 + "]" * 8 + "}",
                     "18446744073709551616", "-18446744073709551617", "9" * 10000,
                     "9" * 10000 + "(0)", "18446744073709551616(0)", "[" * 9 + "]" * 9, "[" * 100000,
                     "18(" * 100000):
            with self.subTest(text[:40]):
                self.assertRaises(r.BadFile, r.parse_diag, text)
        for value in (None, 1, [], b"1"):
            self.assertRaises(r.BadFile, r.parse_diag, value)

    def test_round_trip_and_random_text(self):
        rng = random.Random(3)
        for _ in range(3000):
            value = random_item(rng)
            text = diag(value)
            self.assertEqual(r.parse_diag(text), value, text)
            chars = list(text)
            for _ in range(rng.randrange(1, 4)):
                chars[rng.randrange(len(chars))] = rng.choice("[]{}(),:h'\"\\-0123456789abf \n.x")
            try:
                r.parse_diag("".join(chars))
            except r.BadFile:
                pass


# ---------------------------------------------------------------- records

TID = hx("01a21e97e2017b1baa7e76cb5c5c64ab")
EID = hx("01a21e9c75e271e785b8ef3e60cf1f3b")
D = bytes(range(32))
NOW = 1_800_000_000
TOP = 67108864


def provenance():
    return {0: 2, 1: 1, 2: "who", 3: "what", 4: NOW, 5: "where", 6: "why"}


def submission():
    return {0: 5, 1: 1, 2: TID, 3: "source-01", 4: "HIGH", 5: "route-high", 6: D, 7: 1,
            8: NOW, 9: 1, 10: "CDS_SUBMITTED"}


def gateway():
    return {0: 6, 1: 1, 2: TID, 3: "gateway-01", 4: "LOW", 5: D, 6: 1, 7: NOW,
            8: "GATEWAY_RECEIVED", 9: D}


def audit():
    return {0: 9, 1: 1, 2: EID, 3: "source-01", 4: 0, 5: NOW, 6: "CDS_SUBMITTED", 7: "LOCAL"}


def key_entry(purpose="authorization-signing", alg="ed25519", public=D):
    return {1: purpose, 2: alg, 3: sha(public)[:16], 4: public}


def trust_entry(purpose="receipt-signing-high", alg="ed25519", public=D, who="high-drop-01"):
    return {1: who, 2: purpose, 3: alg, 4: sha(public)[:16], 5: public}


def appliance(role="CONTROL", keys=None, trusted=None):
    keys = [key_entry()] if keys is None else keys
    trusted = [trust_entry()] if trusted is None else trusted
    return {0: 10, 1: 1, 2: "control-01", 3: role, 4: "development", 5: TOP,
            6: [m(e) for e in keys], 7: [m(e) for e in trusted], 8: NOW}


def changed(base, **fields):
    """base with the fields k<key>=value replaced; DROP removes one."""
    out = dict(base)
    for name, value in fields.items():
        if value is DROP:
            del out[int(name[1:])]
        else:
            out[int(name[1:])] = value
    return out


DROP = object()


class Records(Codes):
    def ok(self, rtype, fields):
        return r.decode(r.encode(m(fields)), rtype).fields

    def no(self, code, rtype, fields):
        with self.subTest(code=code, fields=str(fields)[:200]):
            self.rejects(code, r.decode, r.encode(m(fields)), rtype)

    def test_header_and_key_steps_in_order(self):
        base = provenance()
        self.assertEqual(self.ok(2, base)[2], "who")
        self.rejects("WRONG_RECORD", r.decode, r.encode([]), 2)
        self.rejects("WRONG_RECORD", r.decode, r.encode(Tag(18, [])), 2)
        self.no("WRONG_RECORD", 2, changed(base, k0=5, k1=2))
        self.no("WRONG_RECORD", 2, changed(base, k0=DROP))
        self.no("WRONG_RECORD", 2, changed(base, k0="2"))
        self.no("UNSUPPORTED_VERSION", 2, changed(base, k1=2, k9=0))
        self.no("UNSUPPORTED_VERSION", 2, changed(base, k1=DROP))
        self.no("UNSUPPORTED_VERSION", 2, changed(base, k1=b"\x01"))
        self.no("UNKNOWN_FIELD", 2, changed(base, k7=0, k2=DROP))
        self.no("UNKNOWN_FIELD", 2, {**base, -1: 0})
        self.no("UNKNOWN_FIELD", 2, {**base, "who": "x"})
        self.no("UNKNOWN_FIELD", 2, {**base, b"k": 0})
        for key in ([0], Map(()), Tag(18, [])):
            self.rejects("UNKNOWN_FIELD", r.decode,
                         r.encode(Map(tuple(base.items()) + ((key, 0),))), 2)
        self.no("MISSING_FIELD", 2, changed(base, k6=DROP, k2=""))
        self.no("BAD_VALUE", 2, changed(base, k2=""))

    def test_every_required_field_is_required(self):
        for rtype, base, optional in (
                (2, provenance(), ()), (5, submission(), (11,)), (6, gateway(), (10,)),
                (9, audit(), (8, 9, 10)), (10, appliance(), ())):
            self.ok(rtype, base)
            for key in base:
                if key > 1 and key not in optional and (rtype, key) != (6, 9):
                    self.no("MISSING_FIELD", rtype, changed(base, **{f"k{key}": DROP}))

    def test_no_field_takes_another_type(self):
        for rtype, base in ((2, provenance()), (5, submission()), (6, gateway()), (9, audit()),
                            (10, appliance())):
            for key in base:
                if key > 1:
                    for value in (Map(()), -1, [[]]):
                        self.no("BAD_VALUE", rtype, changed(base, **{f"k{key}": value}))

    def test_text(self):
        for text in ("a", "a" * 128, "é" * 64, " ", " ~", "\U0001f600" * 32):
            self.ok(2, changed(provenance(), k2=text))
        for text in ("", "a" * 129, "é" * 65, "\x00", "a\x1f", "a\n", "\x7f", "\x80", "\x9f", b"a", 1):
            self.no("BAD_VALUE", 2, changed(provenance(), k2=text))

    def test_time_size_and_counts(self):
        self.ok(2, changed(provenance(), k4=0))
        self.ok(2, changed(provenance(), k4=253402300799))
        self.no("BAD_VALUE", 2, changed(provenance(), k4=253402300800))
        self.no("BAD_VALUE", 2, changed(provenance(), k4=-1))
        for key, most in (("k7", TOP), ("k9", 16)):
            for value in (1, most):
                self.ok(5, changed(submission(), **{key: value}))
            for value in (0, most + 1):
                self.no("BAD_VALUE", 5, changed(submission(), **{key: value}))
        self.ok(9, changed(audit(), k4=2**53 - 1))
        self.no("BAD_VALUE", 9, changed(audit(), k4=2**53))

    def test_identifiers(self):
        for value in ("a", "a" + "-9" * 15 + "z", "z0-"):
            self.ok(5, changed(submission(), k3=value))
        for value in ("", "A", "0a", "-a", "a_b", "a.b", "a" * 33, "a\n", "é", b"a"):
            self.no("BAD_VALUE", 5, changed(submission(), k3=value))
        for value in ("A", "A_9", "A" * 48):
            self.ok(9, changed(audit(), k10=value))
        for value in ("", "a", "9A", "_A", "A-B", "A" * 49, "A\n", "A b"):
            self.no("BAD_VALUE", 9, changed(audit(), k10=value))
        for variant in (0x80, 0xbf):
            self.ok(9, changed(audit(), k2=EID[:8] + bytes([variant]) + EID[9:]))
        for value in (EID[:15], EID + b"\0", EID[:6] + b"\x41" + EID[7:], EID[:8] + b"\x00" + EID[9:],
                      EID[:8] + b"\xc0" + EID[9:], EID.hex()):
            self.no("BAD_VALUE", 9, changed(audit(), k2=value))
        for value in (D[:31], D + b"\0", D.hex()):
            self.no("BAD_VALUE", 5, changed(submission(), k6=value))

    def test_fields_are_checked_in_key_order(self):
        # An inner code from key 7 does not come before a bad value at key 4.
        auth = {0: 1, 1: 1, 2: TID, 3: "control-01", 4: -1, 5: NOW, 6: "HIGH",
                7: m(changed(provenance(), k9=0))}
        self.rejects("BAD_VALUE", r.check_record, m(auth), 1, ())
        self.rejects("UNKNOWN_FIELD", r.check_record, m(changed(auth, k4=0)), 1, ())
        # The record's own rules come after every field.
        self.rejects("BAD_VALUE", r.check_record,
                     m(changed(auth, k4=NOW, k7=m(provenance()), k8="")), 1, ())

    def test_embedded_record_size_boundary(self):
        # At the limit the embedded record is read on; one byte over, it is not.
        for rtype in (1, 3):
            empty = len(r.encode(Tag(18, [bytes(300), Map(()), b"", b""])))
            for size, code in ((1024, "ENVELOPE"), (1025, "TOO_LARGE")):
                value = Tag(18, [bytes(300 + size - empty - 4), Map(()), b"", bytes(4)])
                self.assertEqual(len(r.encode(value)), size)
                self.rejects(code, r.embedded_signed(rtype), value, ())
        empty = len(r.encode(m(changed(provenance(), k2="a" * 300)))) - 300
        for size, code in ((1024, "BAD_VALUE"), (1025, "TOO_LARGE")):
            value = m(changed(provenance(), k2="a" * (size - empty)))
            self.assertEqual(len(r.encode(value)), size)
            self.rejects(code, r.embedded_provenance, value, ())

    def test_embedded_provenance(self):
        auth = {0: 1, 1: 1, 2: TID, 3: "control-01", 4: NOW, 5: NOW + 1, 6: "HIGH",
                7: m(provenance())}
        r.check_record(m(auth), 1, ())
        for code, value in (("WRONG_RECORD", b"x"), ("WRONG_RECORD", Map(())),
                            ("UNSUPPORTED_VERSION", m(changed(provenance(), k1=2))),
                            ("MISSING_FIELD", m(changed(provenance(), k2=DROP))),
                            ("BAD_VALUE", m(changed(provenance(), k2=""))),
                            ("TOO_LARGE", m(changed(provenance(), k2="a" * 1100)))):
            self.rejects(code, r.check_record, m(changed(auth, k7=value)), 1, ())
        self.rejects("INCONSISTENT", r.check_record, m(changed(auth, k5=NOW)), 1, ())
        self.rejects("INCONSISTENT", r.check_record, m(changed(auth, k5=NOW - 1)), 1, ())

    def test_manifest_recipients(self):
        manifest = {0: 3, 1: 1, 2: TID, 3: "source-01", 4: "HIGH", 5: D, 6: NOW, 7: D, 8: 1,
                    9: ["HIGH"]}
        for route, recipients, code in (
                ("HIGH", ["HIGH"], None), ("LOW", ["LOW"], None), ("LOW", ["HIGH", "LOW"], None),
                ("HIGH", ["LOW"], "INCONSISTENT"), ("HIGH", ["HIGH", "LOW"], "INCONSISTENT"),
                ("LOW", ["HIGH"], "INCONSISTENT"), ("LOW", ["LOW", "HIGH"], "BAD_VALUE"),
                ("LOW", [], "BAD_VALUE"), ("LOW", ["LOW", "LOW"], "BAD_VALUE"),
                ("LOW", "LOW", "BAD_VALUE"), ("LOW", [b"LOW"], "BAD_VALUE"),
                ("low", ["LOW"], "BAD_VALUE")):
            value = m(changed(manifest, k4=route, k9=recipients))
            if code is None:
                r.check_record(value, 3, ())
            else:
                self.rejects(code, r.check_record, value, 3, ())

    def test_submission_rules(self):
        self.ok(5, changed(submission(), k4="LOW", k5="route-low"))
        self.ok(5, changed(submission(), k10="TRANSFER_FAILED", k11="NO_SPACE"))
        self.ok(5, changed(submission(), k10="TRANSFER_FAILED"))
        self.no("INCONSISTENT", 5, changed(submission(), k5="route-low"))
        self.no("INCONSISTENT", 5, changed(submission(), k4="LOW"))
        self.no("INCONSISTENT", 5, changed(submission(), k11="NO_SPACE"))
        self.no("BAD_VALUE", 5, changed(submission(), k10="DELIVERED"))

    def test_gateway_rules(self):
        for outcome in ("GATEWAY_RECEIVED", "WRONG_ROUTE", "DUPLICATE", "QUARANTINED"):
            self.ok(6, changed(gateway(), k8=outcome))
            without = changed(gateway(), k8=outcome, k9=DROP)
            reasoned = changed(gateway(), k8=outcome, k10="WHY")
            if outcome == "QUARANTINED":
                self.ok(6, without)
            else:
                self.no("INCONSISTENT", 6, without)
            if outcome in ("QUARANTINED", "WRONG_ROUTE"):
                self.ok(6, reasoned)
            else:
                self.no("INCONSISTENT", 6, reasoned)

    def test_collection_rules_over_every_combination(self):
        base = {0: 7, 1: 1, 2: TID, 3: "high-drop-01", 7: D, 8: D, 9: D, 10: NOW}
        allowed = {("HIGH", "DIRECT", "HIGH", False), ("LOW", "DIRECT", "LOW", False),
                   ("HIGH", "PROMOTED", "LOW", True)}
        for collection in ("HIGH", "LOW"):
            for ingest in ("DIRECT", "PROMOTED"):
                for original in ("HIGH", "LOW"):
                    for digest in (False, True):
                        for outcome in ("COLLECTED", "DUPLICATE", "QUARANTINED"):
                            for reason in (False, True):
                                fields = {**base, 4: collection, 5: ingest, 6: original, 11: outcome}
                                if digest:
                                    fields[12] = D
                                if reason:
                                    fields[13] = "WHY"
                                good = (collection, ingest, original, digest) in allowed and (
                                    not reason or outcome == "QUARANTINED")
                                if good:
                                    r.check_record(m(fields), 7, ())
                                else:
                                    self.rejects("INCONSISTENT", r.check_record, m(fields), 7, ())

    def test_promotion_rules(self):
        base = {0: 8, 1: 1, 2: TID, 3: "low-drop-01", 4: "high-drop-01", 6: NOW, 7: D, 8: D, 9: D}
        for mode, approver, good in (
                ("AUTOMATIC", False, True), ("AUTOMATIC", True, False), ("MANUAL", False, False),
                ("MANUAL", True, True), ("SELECTIVE", False, True), ("SELECTIVE", True, True)):
            fields = {**base, 5: mode, **({10: "op-1"} if approver else {})}
            if good:
                r.check_record(m(fields), 8, ())
            else:
                self.rejects("INCONSISTENT", r.check_record, m(fields), 8, ())
        self.rejects("INCONSISTENT", r.check_record,
                     m({**base, 4: "low-drop-01", 5: "AUTOMATIC"}), 8, ())

    def test_audit_rules_over_every_event(self):
        self.assertEqual(len(set(r.EVENTS)), 25)
        schema = (HERE.parent / "schemas/audit-event.cddl").read_text()
        for event in r.EVENTS:
            self.assertIn(f'"{event}"', schema)
            authenticated = changed(audit(), k6=event, k7="AUTHENTICATED", k8=TID, k9=D)
            self.ok(9, authenticated)
            self.no("INCONSISTENT", 9, changed(authenticated, k8=DROP))
            self.no("INCONSISTENT", 9, changed(authenticated, k9=DROP))
            local = changed(audit(), k6=event)
            if event in ("HIGH_COLLECTION_VERIFIED", "ACCOUNTABILITY_COMPLETE"):
                self.no("INCONSISTENT", 9, local)
            else:
                self.ok(9, local)
                self.ok(9, changed(local, k8=TID))
            self.no("INCONSISTENT", 9, changed(local, k9=D))
        self.no("BAD_VALUE", 9, changed(audit(), k6="DELIVERED"))

    def test_appliance_roles(self):
        every = list(r.ALGORITHMS)
        # PROTOCOL.md, section 10, written out again.
        table = {"CONTROL": ("authorization-signing", "receipt-signing-high receipt-signing-low"),
                 "SOURCE": ("manifest-signing",
                            "authorization-signing recipient-high recipient-low"),
                 "HIGH-GATEWAY": ("", "manifest-signing"),
                 "LOW-GATEWAY": ("", "manifest-signing"),
                 "HIGH-DROP": ("receipt-signing-high",
                               "manifest-signing receipt-signing-low promotion-signing"),
                 "LOW-DROP": ("receipt-signing-low promotion-signing", "manifest-signing")}
        self.assertEqual(set(table), set(r.ROLES))
        for role, (own, trusted) in table.items():
            for purpose in every:
                alg = "x25519" if purpose.startswith("recipient") else "ed25519"
                for held, listed, fields in (
                        (own, "keys", appliance(role, [key_entry(purpose, alg)], [])),
                        (trusted, "trusted", appliance(role, [], [trust_entry(purpose, alg)]))):
                    with self.subTest(role=role, purpose=purpose, listed=listed):
                        if purpose in held.split():
                            self.ok(10, fields)
                        else:
                            self.no("INCONSISTENT", 10, fields)

    def test_appliance_entries(self):
        self.ok(10, appliance(keys=[], trusted=[]))
        other = bytes(32)
        self.ok(10, appliance(keys=[key_entry(), key_entry(public=other)]))
        self.no("INCONSISTENT", 10, appliance(keys=[key_entry(), key_entry()]))
        self.no("INCONSISTENT", 10, appliance(trusted=[trust_entry(), trust_entry(who="other")]))
        self.no("INCONSISTENT", 10, appliance(keys=[key_entry(alg="x25519")]))
        self.no("INCONSISTENT", 10, appliance(keys=[changed(key_entry(), k3=bytes(16))]))
        self.no("INCONSISTENT", 10, appliance(trusted=[changed(trust_entry(), k5=other)]))
        self.no("UNKNOWN_FIELD", 10, appliance(keys=[{**key_entry(), 5: bytes(32)}]))
        self.no("MISSING_FIELD", 10, appliance(keys=[changed(key_entry(), k4=DROP)]))
        self.no("MISSING_FIELD", 10, appliance(trusted=[changed(trust_entry(), k1=DROP)]))
        self.no("BAD_VALUE", 10, appliance(keys=[changed(key_entry(), k2="rsa")]))
        for field, length in (("k3", 15), ("k3", 17), ("k4", 31), ("k4", 33)):
            self.no("BAD_VALUE", 10, appliance(keys=[changed(key_entry(), **{field: bytes(length)})]))
        self.no("BAD_VALUE", 10, changed(appliance(), k6=[0]))
        many = [key_entry(public=sha(bytes([i]))) for i in range(17)]
        self.ok(10, appliance(keys=many[:16]))
        self.no("BAD_VALUE", 10, appliance(keys=many))
        trusted = [trust_entry(public=sha(bytes([i]))) for i in range(65)]
        self.ok(10, appliance(trusted=trusted[:64]))
        self.no("BAD_VALUE", 10, appliance(trusted=trusted))

    def test_size_limits_come_first(self):
        limits = {1: 1024, 2: 1024, 3: 1024, 5: 1024, 6: 1024, 7: 1024, 8: 1024, 9: 1024,
                  10: 65536}
        for rtype, limit in limits.items():
            self.rejects("TOO_LARGE", r.decode, b"\xff" * (limit + 1), rtype)
            self.rejects("MALFORMED", r.decode, b"\xff" * limit, rtype)
        self.assertEqual((r.SIZE_LIMIT[4], r.SIZE_LIMIT[11]), (TOP, TOP))
        self.assertEqual(set(r.SIZE_LIMIT), set(range(1, 12)))


# ---------------------------------------------------------------- signatures


def openssl(*args, cwd):
    return subprocess.run([r.OPENSSL, *args], cwd=cwd, check=True, capture_output=True,
                          env={"OPENSSL_CONF": "/dev/null"}).stdout


class Signer:
    """A key made for this run, with openssl."""

    def __init__(self, tmp, appliance_id, purpose):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=tmp))
        openssl("genpkey", "-algorithm", "ed25519", "-out", "private.pem", cwd=self.dir)
        public = openssl("pkey", "-in", "private.pem", "-pubout", "-outform", "DER", cwd=self.dir)[-32:]
        self.key = r.Key(appliance_id, purpose, sha(public)[:16], public)

    def sign(self, fields=None, payload=None, protected=None, signature=None, unprotected=None):
        payload = r.encode(m(fields)) if payload is None else payload
        if protected is None:
            protected = r.encode(m({1: -8, 4: self.key.kid}))
        if signature is None:
            (self.dir / "message").write_bytes(r.encode(["Signature1", protected, b"", payload]))
            signature = openssl("pkeyutl", "-sign", "-inkey", "private.pem", "-rawin",
                                "-in", "message", cwd=self.dir)
        unprotected = Map(()) if unprotected is None else unprotected
        return Tag(18, [protected, unprotected, payload, signature])


class Signed(Codes):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.control = Signer(tmp.name, "control-01", "authorization-signing")
        cls.source = Signer(tmp.name, "source-01", "manifest-signing")
        cls.high = Signer(tmp.name, "high-drop-01", "receipt-signing-high")
        cls.low = Signer(tmp.name, "low-drop-01", "receipt-signing-low")
        cls.promoter = Signer(tmp.name, "low-drop-01", "promotion-signing")
        cls.rogue = Signer(tmp.name, "source-01", "manifest-signing")
        cls.trust = tuple(s.key for s in (cls.control, cls.source, cls.high, cls.low, cls.promoter))

    def manifest(self, **fields):
        base = {0: 3, 1: 1, 2: TID, 3: "source-01", 4: "LOW", 5: D, 6: NOW,
                7: sha(b"ciphertext"), 8: 10, 9: ["LOW"]}
        return changed(base, **fields)

    def decode(self, item, rtype):
        return r.decode(r.encode(item), rtype, self.trust)

    def no(self, code, item, rtype=3):
        self.rejects(code, r.decode, r.encode(item), rtype, self.trust)

    def test_a_signed_record(self):
        self.assertEqual(self.decode(self.source.sign(self.manifest()), 3).fields[2], TID)

    def test_envelope(self):
        good = self.source.sign(self.manifest()).value
        kid = self.source.key.kid
        for item in (
                good, Tag(18, good[:3]), Tag(18, good + [0]), Tag(18, Map(())),
                Tag(18, [0, good[1], good[2], good[3]]), Tag(18, [good[0], [], good[2], good[3]]),
                Tag(18, [good[0], good[1], Map(()), good[3]]),
                Tag(18, [good[0], good[1], good[2], good[3].hex()]),
                Tag(18, [good[0], good[1], good[2], "s" * 64]), Tag(18, 5), Tag(18, bytes(4)),
                Tag(18, [good[0], m({4: kid}), good[2], good[3]]),
                Tag(18, [good[0], good[1], good[2], good[3][:63]]),
                Tag(18, [good[0], good[1], good[2], good[3] + b"\0"])):
            self.no("ENVELOPE", item)
        for protected in (
                b"", Map(()), m({1: -8}), m({4: kid}), m({1: -7, 4: kid}), m({1: -8, 4: kid[:15]}),
                m({1: -8, 4: kid + b"\0"}), m({1: -8, 3: 0, 4: kid})):
            raw = protected if isinstance(protected, bytes) else r.encode(protected)
            # Signed over these very bytes: only the header is at fault.
            self.no("ENVELOPE", self.source.sign(self.manifest(), protected=raw))
        long_form = hx("a2180127" "0450") + kid
        self.no("ENVELOPE", self.source.sign(self.manifest(), protected=long_form))

    def test_trust_and_signature(self):
        self.no("UNTRUSTED_KEY", self.rogue.sign(self.manifest()))
        self.no("UNTRUSTED_KEY", self.control.sign(self.manifest()))
        self.rejects("UNTRUSTED_KEY", r.decode, r.encode(self.source.sign(self.manifest())), 3, ())
        twice = (self.source.key, self.source.key)
        self.rejects("UNTRUSTED_KEY", r.decode, r.encode(self.source.sign(self.manifest())), 3, twice)
        good = self.source.sign(self.manifest()).value
        for flip in (0, 31, 32, 63):
            signature = bytearray(good[3])
            signature[flip] ^= 1
            self.no("BAD_SIGNATURE", Tag(18, good[:3] + [bytes(signature)]))
        other = r.encode(m(self.manifest(k4="HIGH", k9=["HIGH"])))
        self.no("BAD_SIGNATURE", Tag(18, [good[0], good[1], other, good[3]]))
        # Nothing in the payload is looked at before the signature.
        self.no("BAD_SIGNATURE", Tag(18, [good[0], good[1], b"\xff", good[3]]))
        # A signature under another trusted key's kid.
        stolen = self.rogue.sign(self.manifest(), protected=good[0])
        self.no("BAD_SIGNATURE", stolen)

    def test_payload_steps(self):
        self.no("MALFORMED", self.source.sign(payload=b"\xff"))
        self.no("MALFORMED", self.source.sign(payload=r.encode(m(self.manifest())) + b"\0"))
        self.no("NON_CANONICAL", self.source.sign(payload=b"\xbf\xff"))
        # The payload's depth is counted from 1 again.
        self.no("WRONG_RECORD", self.source.sign(payload=hx("81" * 7 + "80")))
        self.no("MALFORMED", self.source.sign(payload=hx("81" * 8 + "80")))
        self.no("WRONG_RECORD", self.source.sign(self.manifest(k0=8)))
        self.no("UNSUPPORTED_VERSION", self.source.sign(self.manifest(k1=0)))
        self.no("BAD_VALUE", self.source.sign(self.manifest(k8=0, k3="other-01")))
        self.no("INCONSISTENT", self.source.sign(self.manifest(k4="HIGH", k3="other-01")))
        self.no("ISSUER_MISMATCH", self.source.sign(self.manifest(k3="other-01")))

    def receipt(self, **fields):
        manifest = self.manifest()
        base = {0: 7, 1: 1, 2: TID, 3: "low-drop-01", 4: "LOW", 5: "DIRECT", 6: "LOW",
                7: manifest[5], 8: sha(r.encode(self.source.sign(manifest))), 9: manifest[7],
                10: NOW, 11: "COLLECTED"}
        return changed(base, **fields)

    def test_receipt_purpose_matches_collection(self):
        self.decode(self.low.sign(self.receipt()), 7)
        self.decode(self.high.sign(self.receipt(k3="high-drop-01", k4="HIGH", k6="HIGH")), 7)
        self.no("ISSUER_MISMATCH", self.low.sign(self.receipt(k4="HIGH", k6="HIGH")), 7)
        self.no("ISSUER_MISMATCH", self.high.sign(self.receipt(k3="high-drop-01")), 7)
        self.no("ISSUER_MISMATCH", self.low.sign(self.receipt(k3="high-drop-01")), 7)
        self.no("UNTRUSTED_KEY", self.promoter.sign(self.receipt()), 7)

    def package(self, manifest=None, ciphertext=b"ciphertext"):
        manifest = self.source.sign(self.manifest()) if manifest is None else manifest
        return m({0: 4, 1: 1, 2: manifest, 3: ciphertext})

    def test_package(self):
        self.decode(self.package(), 4)
        one = self.source.sign(self.manifest(k7=sha(b"x"), k8=1))
        self.decode(self.package(one, b"x"), 4)
        # The digest is right and only ciphertext_size is not.
        self.no("INCONSISTENT", self.package(self.source.sign(self.manifest(k8=11))), 4)
        self.no("INCONSISTENT", self.package(ciphertext=b"ciphertexT"), 4)
        self.no("INCONSISTENT", self.package(ciphertext=b"ciphertext!"), 4)
        self.no("BAD_VALUE", self.package(ciphertext=b""), 4)
        self.no("ENVELOPE", self.package(r.encode(self.source.sign(self.manifest()))), 4)
        self.no("ENVELOPE", self.package(b"\0" * 2000), 4)
        self.no("ENVELOPE", self.package(m(self.manifest())), 4)
        self.no("UNTRUSTED_KEY", self.package(self.rogue.sign(self.manifest())), 4)
        self.no("ISSUER_MISMATCH", self.package(self.source.sign(self.manifest(k3="x"))), 4)
        self.no("BAD_VALUE", self.package(self.source.sign(self.manifest(k8=0))), 4)
        self.no("TOO_LARGE", self.package(Tag(18, [bytes(1100), Map(()), b"", bytes(64)])), 4)

    def test_sealed(self):
        auth = {0: 1, 1: 1, 2: TID, 3: "control-01", 4: NOW, 5: NOW + 1, 6: "LOW",
                7: m(provenance())}
        sealed = {0: 11, 1: 1, 2: self.control.sign(auth), 3: sha(b"content"), 4: b"content"}
        self.decode(m(sealed), 11)
        self.decode(m(changed(sealed, k3=sha(b"x"), k4=b"x")), 11)
        self.no("INCONSISTENT", m(changed(sealed, k4=b"contenT")), 11)
        self.no("BAD_VALUE", m(changed(sealed, k4=b"")), 11)
        self.no("ENVELOPE", m(changed(sealed, k2=m(auth))), 11)
        self.no("UNTRUSTED_KEY", m(changed(sealed, k2=self.source.sign(auth))), 11)
        self.no("INCONSISTENT",
                m(changed(sealed, k2=self.control.sign(changed(auth, k5=NOW)))), 11)

    def bundle(self, manifest=None, receipt=None, promotion=None, local="high-drop-01",
               after_receipt=None):
        manifest = self.manifest() if manifest is None else manifest
        envelope = self.source.sign(manifest)
        digest = sha(r.encode(envelope))
        package = r.encode(self.package(envelope))
        low = {**self.receipt(), 7: manifest[5], 8: digest, 9: manifest[7], **(receipt or {})}
        signer = self.high if low[4] == "HIGH" else self.low
        low = r.encode(signer.sign(low))
        promo = {0: 8, 1: 1, 2: manifest[2], 3: "low-drop-01", 4: "high-drop-01",
                 5: "AUTOMATIC", 6: NOW, 7: manifest[5], 8: digest, 9: sha(low),
                 **(promotion or {})}
        if after_receipt:
            low = after_receipt
        return lambda: r.check_bundle(package, low, r.encode(self.promoter.sign(promo)), local,
                                      self.trust)

    def test_bundle(self):
        self.bundle()()
        self.bundle(receipt={11: "DUPLICATE"})()
        other, flipped = EID, bytes(32)
        high = self.manifest(k4="HIGH", k9=["HIGH"])
        for step, call in (
                ("P4", self.bundle(manifest=high)),
                ("P5", self.bundle(receipt={3: "high-drop-01", 4: "HIGH", 6: "HIGH"})),
                ("P6", self.bundle(local="high-drop-02")),
                ("P6", self.bundle(promotion={4: "high-drop-02"})),
                ("P7", self.bundle(receipt={2: other})),
                ("P7", self.bundle(promotion={2: other})),
                ("P7", self.bundle(receipt={2: other}, promotion={2: other})),
                ("P8", self.bundle(receipt={8: flipped})),
                ("P8", self.bundle(promotion={8: flipped})),
                ("P8", self.bundle(receipt={7: flipped})),
                ("P8", self.bundle(promotion={7: flipped})),
                ("P8", self.bundle(receipt={9: flipped})),
                ("P8", self.bundle(promotion={9: flipped}))):
            with self.subTest(step):
                with self.assertRaises(r.Rejected) as caught:
                    call()
                self.assertEqual(caught.exception.code, "BUNDLE_MISMATCH", str(caught.exception))
                self.assertIn(step + ":", str(caught.exception))
        # A promoter its key does not belong to fails in record 8 itself (P3).
        self.rejects("ISSUER_MISMATCH", self.bundle(promotion={3: "other-01"}))
        self.rejects("NOT_ELIGIBLE", self.bundle(receipt={11: "QUARANTINED"}))
        # P4 to P8 come before P9, and P1 to P3 before them all.
        self.rejects("BUNDLE_MISMATCH", self.bundle(receipt={11: "QUARANTINED"}, local="other"))
        self.rejects("MALFORMED", self.bundle(local="other", after_receipt=b"\xff"))

    def test_bundle_promoter_not_the_receiver(self):
        # Both records verify; only the receiver of the receipt differs.
        second = Signer(self.control.dir.parent, "low-drop-02", "receipt-signing-low")
        manifest = self.manifest()
        envelope = self.source.sign(manifest)
        digest = sha(r.encode(envelope))
        low = r.encode(second.sign({**self.receipt(), 3: "low-drop-02", 8: digest}))
        promo = r.encode(self.promoter.sign(
            {0: 8, 1: 1, 2: TID, 3: "low-drop-01", 4: "high-drop-01", 5: "AUTOMATIC", 6: NOW,
             7: D, 8: digest, 9: sha(low)}))
        with self.assertRaises(r.Rejected) as caught:
            r.check_bundle(r.encode(self.package(envelope)), low, promo, "high-drop-01",
                           self.trust + (second.key,))
        self.assertEqual(caught.exception.code, "BUNDLE_MISMATCH")
        self.assertIn("P7: the promoter", str(caught.exception))


class Openssl(unittest.TestCase):
    """Only openssl's two plain answers count. Anything else is not a verdict."""

    def fake(self, script):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "openssl"
        path.write_text("#!/bin/sh\n" + script + "\n")
        path.chmod(0o755)
        patch = mock.patch.object(r, "OPENSSL", str(path))
        patch.start()
        self.addCleanup(patch.stop)

    def verdict(self):
        return r.ed25519_verifies(r.KAT_PUBLIC, r.KAT_MESSAGE, r.KAT_SIGNATURE)

    def test_known_answer(self):
        self.assertTrue(self.verdict())
        self.assertFalse(r.ed25519_verifies(r.KAT_PUBLIC, b"\x73", r.KAT_SIGNATURE))
        r.check_openssl()

    def test_other_sizes_are_not_judged(self):
        for args in ((r.KAT_PUBLIC[:31], b"r", r.KAT_SIGNATURE), (r.KAT_PUBLIC, b"", r.KAT_SIGNATURE),
                     (r.KAT_PUBLIC, b"r", r.KAT_SIGNATURE[:63])):
            self.assertRaises(r.ToolError, r.ed25519_verifies, *args)

    def test_anything_else_is_an_error(self):
        for script in (
                "exit 0", "exit 1", "echo Signature Verification Failure; exit 0",
                "echo Signature Verified Successfully; exit 1",
                "echo Signature Verified Successfully; exit 2",
                "echo Signature Verification Failure; exit 2",
                "echo extra; echo Signature Verified Successfully", "echo Could not read key; exit 1",
                "kill -9 $$"):
            with self.subTest(script):
                self.fake(script)
                self.assertRaises(r.ToolError, self.verdict)

    def test_missing_program(self):
        with mock.patch.object(r, "OPENSSL", "/nonexistent/openssl"):
            self.assertRaises(r.ToolError, self.verdict)

    def test_openssl_that_always_answers_alike_fails_the_known_answer(self):
        for script in ("echo Signature Verified Successfully",
                       "echo Signature Verification Failure; exit 1"):
            with self.subTest(script):
                self.fake(script)
                self.assertRaises(r.ToolError, r.check_openssl)

    def test_path_is_not_searched(self):
        self.assertTrue(os.path.isabs(r.OPENSSL))
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            self.assertTrue(self.verdict())


class Trust(unittest.TestCase):
    def entry(self, public=D, **over):
        return {"appliance_id": "a", "purpose": "manifest-signing",
                "kid": sha(public)[:16].hex(), "public_key": public.hex(), **over}

    def test_good(self):
        self.assertEqual(r.load_trust([self.entry()])[0].public_key, D)

    def test_refused(self):
        extra = {**self.entry(), "note": ""}
        for listed in (None, {}, [], [None], [extra], [self.entry(kid="00" * 16)],
                       [self.entry(purpose="recipient-high")], [self.entry(appliance_id=1)],
                       [self.entry(public_key=D.hex().upper())], [self.entry(D[:31])],
                       [self.entry(), self.entry()],
                       [self.entry(), self.entry(purpose="promotion-signing")]):
            with self.subTest(str(listed)[:120]):
                self.assertRaises(r.BadFile, r.load_trust, listed)

    def test_small_order_keys(self):
        self.assertEqual(len(r.SMALL_ORDER), 7)
        for text in r.SMALL_ORDER:
            for sign in (0, 0x80):
                public = hx(text)[:31] + bytes([hx(text)[31] | sign])
                self.assertRaises(r.BadFile, r.load_trust, [self.entry(public)])

    def test_why_small_order_keys_are_refused(self):
        # openssl accepts this signature, made with no private key.
        identity = b"\x01" + bytes(31)
        self.assertTrue(r.ed25519_verifies(identity, b"anything", identity + bytes(32)))


# ---------------------------------------------------------------- the golden vectors


def run_main(directory):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = r.main(["refdecode", str(directory)])
    return status, out.getvalue() + err.getvalue()


class Vectors(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name) / "vectors"
        shutil.copytree(r.VECTORS, self.dir)

    def doc(self, name):
        return json.loads((r.VECTORS / f"{name}.json").read_text())

    def write(self, name, doc):
        (self.dir / f"{name}.json").write_text(json.dumps(doc))

    def problems(self, name, doc):
        self.write(name, doc)
        return r.check_file(self.dir / f"{name}.json")[1]

    def test_the_golden_vectors_agree(self):
        status, output = run_main(r.VECTORS)
        self.assertEqual(status, 0, output)
        total = sum(len(d["valid"]) + len(d["invalid"])
                    for d in map(self.doc, r.CHECKERS))
        self.assertIn(f"ok: {total} golden vectors in 13 files agree", output)

    def test_command_line(self):
        run = lambda *a: subprocess.run([sys.executable, "-I", str(SCRIPT), *a], capture_output=True)
        self.assertEqual(run().returncode, 0)
        self.assertEqual(run(str(self.dir)).returncode, 0)
        doc = self.doc("manifest")
        doc["invalid"][0]["error"] = "MALFORMED"
        self.write("manifest", doc)
        result = run(str(self.dir))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"manifest.json: invalid 'keys-out-of-order'", result.stderr)
        self.assertEqual(run(str(self.dir), "more").returncode, 2)
        self.assertEqual(run(str(self.dir / "none")).returncode, 1)

    def each_vector_disagrees(self, group, change, only=lambda v: True):
        """After change, every vector of group is reported, in every file."""
        seen = 0
        for name in r.CHECKERS:
            doc = self.doc(name)
            hit = [v for v in doc[group] if only(v)]
            for v in hit:
                change(v)
            problems = self.problems(name, doc)
            self.assertEqual(len(problems), len(hit), f"{name}: {problems[:5]}")
            for v, problem in zip(hit, problems):
                self.assertIn(repr(v["name"]), problem)
            seen += len(hit)
        self.assertGreater(seen, 0)

    def test_every_stated_error_code_is_checked(self):
        codes = sorted(r.CODES)

        def next_code(v):
            v["error"] = codes[(codes.index(v["error"]) + 1) % len(codes)]
        self.each_vector_disagrees("invalid", next_code)

    def test_every_stated_field_is_checked(self):
        def other_diag(key):
            def change(v):
                v[key] = f"[{v[key]}]" if v[key].count("[") + v[key].count("{") < 6 else "0"
            return change
        for group in ("valid", "invalid"):
            self.each_vector_disagrees(group, other_diag("diag"), lambda v: "diag" in v)
        self.each_vector_disagrees("valid", other_diag("payload_diag"),
                                   lambda v: "payload_diag" in v)

    def test_one_changed_value_deep_in_the_notation(self):
        for name, key, old, new in (
                ("authorization", "payload_diag", '"op-0042"', '"op-0043"'),
                ("authorization", "payload_diag", '6: "HIGH"', '6: "LOW"'),
                ("authorization", "diag", "h'7ee18a", "h'7ee18b"),
                ("provenance", "diag", "Integration testing", "Integration testing "),
                ("appliance", "diag", "67108864", "67108863")):
            doc = self.doc(name)
            vector = next(v for v in doc["valid"] if old in v.get(key, ""))
            vector[key] = vector[key].replace(old, new, 1)
            problems = self.problems(name, doc)
            self.assertEqual(len(problems), 1, problems)
            self.assertIn("differs from the decoded bytes", problems[0])

    def test_every_digest_and_encoding_is_checked(self):
        self.each_vector_disagrees("valid", lambda v: v.update(sha256="00" * 32),
                                   lambda v: "sha256" in v)

        def truncate(v):
            for key in ("hex", "low_receipt"):
                if key in v:
                    v[key] = v[key][:-2]
                    if "sha256" in v:
                        v["sha256"] = sha(hx(v[key])).hex()
        self.each_vector_disagrees("valid", truncate)

    def test_every_byte_of_a_valid_signed_vector_matters(self):
        for name in ("authorization", "manifest", "collection-receipt", "promotion", "package",
                     "sealed"):
            doc = self.doc(name)
            trust = r.load_trust(doc["trust"])
            rtype = r.RECORD_FILES[name]
            data = hx(doc["valid"][0]["hex"])
            r.decode(data, rtype, trust)
            for i in range(len(data)):
                changed_ = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
                with self.assertRaises(r.Rejected, msg=f"{name} byte {i}"):
                    r.decode(changed_, rtype, trust)
                with self.assertRaises(r.Rejected, msg=f"{name} cut at {i}"):
                    r.decode(data[:i], rtype, trust)

    def test_mutated_vectors_only_ever_reject_with_a_code(self):
        rng = random.Random(4)
        for name, rtype in r.RECORD_FILES.items():
            doc = self.doc(name)
            trust = r.load_trust(doc["trust"]) if "trust" in doc else ()
            for _ in range(300):
                data = mutated(rng, hx(rng.choice(doc["valid"] + doc["invalid"])["hex"]))
                try:
                    r.decode(data, rtype, trust)
                except r.Rejected as e:
                    self.assertIn(e.code, r.CODES)

    def test_a_valid_vector_listed_as_invalid_and_the_reverse(self):
        doc = self.doc("submission")
        good, bad = copy.deepcopy(doc["valid"][0]), copy.deepcopy(doc["invalid"][0])
        doc["invalid"][0] = {"name": "x", "description": "", "hex": good["hex"], "diag": good["diag"],
                             "error": "BAD_VALUE"}
        doc["valid"][0] = {"name": "y", "description": "", "hex": bad["hex"], "diag": good["diag"],
                           "sha256": sha(hx(bad["hex"])).hex()}
        problems = self.problems("submission", doc)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("NON_CANONICAL", problems[0])
        self.assertIn("but it is accepted", problems[1])

    def test_diag_is_present_exactly_when_the_bytes_decode(self):
        doc = self.doc("submission")
        decodes = next(v for v in doc["invalid"] if "diag" in v)
        del decodes["diag"]
        cannot = next(v for v in doc["invalid"] if "diag" not in v and v is not decodes)
        cannot["diag"] = "{}"
        problems = self.problems("submission", doc)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("there is no diag", problems[0] + problems[1])
        self.assertIn("do not decode", problems[0] + problems[1])

    def test_a_malformed_file_is_a_disagreement(self):
        def first(group):
            return lambda d: d[group][0]
        cases = [
            ("manifest", lambda d: d.update(record_type=4)),
            ("manifest", lambda d: d.update(record_type=3.0)),
            ("manifest", lambda d: d.update(schema_version=True)),
            ("manifest", lambda d: d.update(signed=1)),
            ("manifest", lambda d: d.update(signed=False)),
            ("manifest", lambda d: d.update(schema="schemas/package.cddl")),
            ("manifest", lambda d: d.update(extra=1)),
            ("manifest", lambda d: d.pop("trust")),
            ("manifest", lambda d: d.pop("valid")),
            ("manifest", lambda d: d.update(trust=[])),
            ("manifest", lambda d: d["trust"].pop(1)),
            ("manifest", lambda d: d.update(valid=d["valid"][:2])),
            ("manifest", lambda d: d.update(invalid=d["invalid"][:2])),
            ("manifest", lambda d: d.update(invalid={})),
            ("manifest", lambda d: d["valid"].append("x")),
            ("manifest", lambda d: d["valid"].append(d["valid"][0])),
            ("manifest", lambda d: first("valid")(d).update(extra=1)),
            ("manifest", lambda d: first("valid")(d).pop("diag")),
            ("manifest", lambda d: first("valid")(d).pop("payload_diag")),
            ("manifest", lambda d: first("valid")(d).pop("sha256")),
            ("manifest", lambda d: first("valid")(d).pop("name")),
            ("manifest", lambda d: first("valid")(d).update(hex=1)),
            ("manifest", lambda d: first("valid")(d).update(hex="D2")),
            ("manifest", lambda d: first("invalid")(d).pop("error")),
            ("manifest", lambda d: first("invalid")(d).update(error="REJECTED")),
            ("manifest", lambda d: first("invalid")(d).update(error=["MALFORMED"])),
            ("provenance", lambda d: d.update(trust=[])),
            ("provenance", lambda d: first("valid")(d).update(payload_diag="{}")),
            ("promotion-bundle", lambda d: d.pop("trust")),
            ("promotion-bundle", lambda d: first("valid")(d).update(local_appliance="high-drop-02")),
            ("promotion-bundle", lambda d: first("valid")(d).update(local_appliance=1)),
            ("promotion-bundle", lambda d: first("valid")(d).pop("promotion")),
            ("promotion-bundle", lambda d: first("invalid")(d).pop("error")),
            ("cbor-profile", lambda d: first("valid")(d).update(diag="0")),
            ("cbor-profile", lambda d: first("valid")(d).update(sha256="")),
            ("cbor-profile", lambda d: first("invalid")(d).update(diag="0")),
            ("cbor-profile", lambda d: d.update(valid=[])),
            ("cbor-profile", lambda d: d.update(invalid=[])),
            ("cbor-profile", lambda d: d.update(extra=1)),
            ("promotion-bundle", lambda d: d.update(extra=1)),
            ("promotion-bundle", lambda d: d.update(valid=d["valid"][:2])),
            ("promotion-bundle", lambda d: first("invalid")(d).update(local_appliance=1)),
        ]
        for i, (name, change) in enumerate(cases):
            with self.subTest(i=i, file=name):
                doc = self.doc(name)
                change(doc)
                self.assertTrue(self.problems(name, doc))
        # One such file fails the whole run.
        for name, _ in cases:
            self.write(name, self.doc(name))
        doc = self.doc("provenance")
        doc.update(trust=[])
        self.write("provenance", doc)
        self.assertEqual(run_main(self.dir)[0], 1)

    def test_unreadable_json(self):
        path = self.dir / "manifest.json"
        text = path.read_text()
        for content in (b"", b"[]", b"{", b"\xff", b"NaN", b"[" * 100000,
                        text.replace('"signed": true', '"signed": true, "x": NaN').encode(),
                        text.replace('"description": "', '"description": Infinity, "d": "').encode(),
                        text.replace('"signed": true', '"signed": true, "signed": true').encode(),
                        text.replace('"record_type": 3', '"record_type": ' + "9" * 10000).encode()):
            with self.subTest(content[:60]):
                path.write_bytes(content)
                self.assertTrue(r.check_file(path)[1])
        self.assertEqual(run_main(self.dir)[0], 1)
        path.unlink()
        path.mkdir()
        self.assertTrue(r.check_file(path)[1])
        self.assertEqual(run_main(self.dir)[0], 1)

    def test_the_set_of_files_is_fixed(self):
        # Which files there are is the question here, not what they hold.
        contents = mock.patch.object(r, "check_file", return_value=(1, []))
        contents.start()
        self.addCleanup(contents.stop)
        self.assertEqual(run_main(self.dir)[0], 0)
        for name in r.CHECKERS:
            path = self.dir / f"{name}.json"
            path.unlink()
            status, output = run_main(self.dir)
            self.assertEqual(status, 1)
            self.assertIn(f"{name}.json: expected vector file is missing", output)
            shutil.copy(r.VECTORS / path.name, path)
        for extra in ("new-record.json", "manifest.JSON"):
            (self.dir / extra).write_text("{}")
            status, output = run_main(self.dir)
            self.assertEqual(status, 1)
            self.assertIn(f"{extra}: no rule for this vector file", output)
            (self.dir / extra).unlink()
        empty = self.dir / "empty"
        empty.mkdir()
        self.assertEqual(run_main(empty)[0], 1)
        self.assertEqual(set(r.CHECKERS) - {r.BUNDLE_FILE, r.PROFILE_FILE},
                         {p.stem for p in (HERE.parent / "schemas").glob("*.cddl")} - {"common"})

    def test_a_constant_that_is_not_json_is_refused_wherever_it_is(self):
        path = self.dir / "manifest.json"
        doc = self.doc("manifest")
        doc["note"] = float("nan")
        self.write("manifest", doc)
        self.assertIn("NaN is not JSON", r.check_file(path)[1][0])

    def test_the_profile_items_are_under_the_parser_ceiling(self):
        with mock.patch.object(r, "CEILING", 8):
            problems = r.check_file(r.VECTORS / "cbor-profile.json")[1]
        self.assertTrue(any("TOO_LARGE" in p for p in problems))
        self.assertFalse(any("'depth-8-empty-arrays'" in p for p in problems), problems)

    def test_openssl_is_proved_before_any_vector(self):
        with mock.patch.object(r, "check_openssl", side_effect=r.ToolError("no")):
            status, output = run_main(self.dir)
        self.assertEqual(status, 1)
        self.assertIn("cannot check: no", output)

    def test_no_openssl_fails_the_run(self):
        with mock.patch.object(r, "OPENSSL", "/nonexistent/openssl"):
            status, output = run_main(self.dir)
        self.assertEqual(status, 1)
        self.assertIn("cannot check", output)

    def test_openssl_failing_midway_never_agrees(self):
        real = r.ed25519_verifies

        def failing(public, message, signature):
            if public == r.KAT_PUBLIC:
                return real(public, message, signature)
            raise r.ToolError("broken")
        with mock.patch.object(r, "ed25519_verifies", failing):
            status, output = run_main(self.dir)
        self.assertEqual(status, 1)
        self.assertNotIn("ok:", output)


class Independence(unittest.TestCase):
    def test_imports_only_the_standard_library(self):
        imported = set()
        for node in ast.walk(ast.parse(SCRIPT.read_text())):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split(".")[0])
        self.assertLessEqual(imported, set(sys.stdlib_module_names))


if __name__ == "__main__":
    unittest.main()
