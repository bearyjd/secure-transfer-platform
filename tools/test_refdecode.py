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
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import NamedTuple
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

    def test_reserved_and_misplaced_additional_information(self):
        # RFC 8949 section 3: 28 to 30 are reserved on every major type, 31 has
        # no meaning on integers and tags, and a break may not stand alone. None
        # of it is well formed, whatever follows.
        initial = [major << 5 | info for major in range(8) for info in (28, 29, 30)]
        initial += [major << 5 | 31 for major in (0, 1, 6, 7)]
        self.assertTrue({0x1f, 0x3f, 0xdf, 0xff} <= set(initial))
        # Read as indefinite-length items, these would only be non-canonical.
        for text in ("1fff", "3fff", "dfff00ff"):
            with self.subTest(text):
                self.rejects("MALFORMED", r.decode_item, hx(text))
        for first in initial:
            for rest in ("", "ff", "00", "00ff", "0000ff", "ffff", "00" * 16):
                for before in ("", "81"):
                    text = before + f"{first:02x}" + rest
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

    def test_a_mark_that_opens_nothing_is_not_an_item(self):
        for text in (")", "]", "}", ":", ",", "(", ")}", ":}", ",}", "(}", "]}", "[)}]", "18(,})"):
            with self.subTest(text):
                self.assertRaises(r.BadFile, r.parse_diag, text)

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

    def test_only_tag_18_is_a_signed_record(self):
        good = self.source.sign(self.manifest()).value
        for number in (0, 17, 19):
            for value in (Tag(number, good), Tag(number, [bytes(1100), Map(()), b"", bytes(64)])):
                with self.subTest(number=number):
                    self.rejects("ENVELOPE", r.verify_signed, value, 3, self.trust)
                    self.rejects("ENVELOPE", r.embedded_signed(3), value, self.trust)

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


# ---------------------------------------------------------------- every record, from PROTOCOL.md
# What follows is PROTOCOL.md written out a second time, as tables: which key
# purposes sign which record, and every field of every record and entry. None
# of it is read from the decoder.

# "Purposes and algorithms", section 10.
ALG_OF = {"authorization-signing": "ed25519", "manifest-signing": "ed25519",
          "receipt-signing-high": "ed25519", "receipt-signing-low": "ed25519",
          "promotion-signing": "ed25519", "recipient-high": "x25519", "recipient-low": "x25519"}

# "The records": each signed record, and the key purposes that sign it.
SIGNED_BY = {1: ("authorization-signing",), 3: ("manifest-signing",),
             7: ("receipt-signing-high", "receipt-signing-low"), 8: ("promotion-signing",)}


def event_names():
    """The names in audit-event.cddl, which section 9 refers to."""
    schema = (HERE.parent / "schemas/audit-event.cddl").read_text()
    block = re.search(r'^event = ((?:"[A-Z_]+"\s*/\s*)*"[A-Z_]+")', schema, re.MULTILINE).group(1)
    return tuple(re.findall(r'"([A-Z_]+)"', block))


ROUTES = ("HIGH", "LOW")
FLOWS = ("route-high", "route-low")
STATUSES = ("CDS_SUBMITTED", "TRANSFER_FAILED")
GATEWAY_OUTCOMES = ("GATEWAY_RECEIVED", "WRONG_ROUTE", "DUPLICATE", "QUARANTINED")
INGESTS = ("DIRECT", "PROMOTED")
COLLECTION_OUTCOMES = ("COLLECTED", "DUPLICATE", "QUARANTINED")
MODES = ("AUTOMATIC", "MANUAL", "SELECTIVE")
EVIDENCE = ("LOCAL", "AUTHENTICATED")
ROLE_NAMES = ("CONTROL", "SOURCE", "HIGH-GATEWAY", "LOW-GATEWAY", "HIGH-DROP", "LOW-DROP")
ENVIRONMENTS = ("development", "test", "production")
ALGS = ("ed25519", "x25519")
EVERY_NAME = frozenset(
    ROUTES + FLOWS + STATUSES + GATEWAY_OUTCOMES + INGESTS + COLLECTION_OUTCOMES + MODES
    + EVIDENCE + ROLE_NAMES + ENVIRONMENTS + ALGS + tuple(ALG_OF) + event_names())

# One or more values of every CBOR type the profile has.
ONE_OF_EACH = (0, 1, -1, b"x", bytes(16), bytes(32), "x", "HIGH", [], [0], Map(()), m({0: 0}),
               Tag(18, 0))


class Kind(NamedTuple):
    cbor: type
    good: tuple      # values the type allows
    bad: tuple       # values of the same CBOR type that it does not
    code: str = "BAD_VALUE"

    def wrong(self):
        """Every value the field must refuse."""
        return self.bad + tuple(v for v in ONE_OF_EACH if type(v) is not self.cbor)


def names(*allowed):
    """An enumeration: exactly these, case and all."""
    near = [n for a in allowed for n in (a.lower(), a.upper(), a.title(), a + " ", " " + a,
                                         a + "\n", a[:-1], a + a[-1])]
    other = sorted((EVERY_NAME | set(near) | {"", "DELIVERED"}) - set(allowed))
    return Kind(str, allowed, tuple(other) + tuple(a.encode() for a in allowed)
                + tuple([a] for a in allowed))


def integers(low, high):
    return Kind(int, (low, low + 1, high - 1, high),
                (low - 1, high + 1, -1, -high - 1, 2**64 - 1, str(low), str(high)))


def byte_strings(length, good):
    return Kind(bytes, good, (b"", good[0][:length - 1], good[0] + b"\0", good[0] * 2,
                              good[0].hex(), good[0].hex()[:length]))


def texts(good, bad):
    return Kind(str, good, bad + tuple(v.encode() for v in good[:2]))


UUID7 = Kind(bytes,
             # version 7 with any low nibble; variant 10 with any other bits
             (TID, EID, EID[:6] + b"\x70" + EID[7:], EID[:6] + b"\x7f" + EID[7:],
              EID[:8] + b"\x80" + EID[9:], EID[:8] + b"\xbf" + EID[9:]),
             (b"", EID[:15], EID + b"\0", EID.hex(), bytes(16), b"\xff" * 16)
             + tuple(EID[:6] + bytes([v]) + EID[7:] for v in (0x01, 0x41, 0x61, 0x6f, 0x80, 0xf1))
             + tuple(EID[:8] + bytes([v]) + EID[9:] for v in (0x00, 0x3f, 0x7f, 0xc0, 0xff)))
DIGEST = byte_strings(32, (D, bytes(32), b"\xff" * 32))
KID = byte_strings(16, (D[:16], bytes(16)))
PUBLIC_KEY = byte_strings(32, (D, bytes(32)))
# 1 byte to the parser ceiling; the upper end is tested on its own.
CONTENT = Kind(bytes, (b"x",), (b"", "x"))
TIME = integers(0, 253402300799)
SIZE = integers(1, TOP)
SEQUENCE = integers(0, 2**53 - 1)
ATTEMPT = integers(1, 16)
APPLIANCE_ID = texts(
    ("a", "z", "a0", "a-", "a--9", "a" * 32, "a" + "-9" * 15 + "z"),
    ("", "A", "aA", "Source-01", "0a", "9", "-a", "_a", ".a", "a_b", "a.b", "a b", " a", "a ",
     "a\n", "a\0", "é", "aé", "a/b", "a:b", "a" * 33, "a" * 64))
OPERATOR_ID = texts(
    ("a", "z", "0", "9", "0a", "a.b_c-d", "a.", "a_", "a-", "9..", "op-0042", "a" * 32,
     "0" + "._-" * 10 + "z"),
    ("", "A", "Z", "aA", "Op-1", "OP", ".", "_", "-", ".a", "_a", "-a", "a b", " a", "a ", "a\n",
     "a\0", "é", "aé", "a/b", "a:b", "a@b", "a+b", "a" * 33, "0" * 33, "a" * 64))
REASON_CODE = texts(
    ("A", "Z", "A9", "A_", "A_9", "Z0__", "A" * 48),
    ("", "a", "Aa", "9", "9A", "_", "_A", "-A", "A-B", "A.B", "A B", " A", "A ", "A\n", "A\0",
     "É", "AÉ", "A" * 49, "A" * 96))
TEXT_128 = texts(
    ("a", " ", "~", "\xa0", "é", "a" * 128, "é" * 64, "\U0001f600" * 32),
    ("", "a" * 129, "é" * 65, "é" * 64 + "a", "\0", "\x1f", "a\tb", "a\n", "\rb", "\x7f", "a\x80",
     "\x85", "\x9f"))
RECIPIENTS = Kind(list, (["HIGH"], ["LOW"], ["HIGH", "LOW"]),
                  ([], [0], [[]], ["LOW", "HIGH"], ["HIGH", "HIGH"], ["LOW", "LOW"],
                   ["HIGH", "LOW", "LOW"], ["HIGH", "HIGH", "LOW"], ["low"], ["High"], [b"LOW"],
                   [b"HIGH", b"LOW"], [["LOW"]], ["MEDIUM"], ["HIGH", "MEDIUM"], ["LOW", 0]))
# A field that holds a record fails as that record would: at step 8 for
# provenance, and with ENVELOPE where a signed record belongs.
PROVENANCE_FIELD = Kind(type(None), (), (), "WRONG_RECORD")
SIGNED_FIELD = Kind(type(None), (), (), "ENVELOPE")
PURPOSE = names(*ALG_OF)
ALG = names(*ALGS)

KEY_ENTRY = {1: PURPOSE, 2: ALG, 3: KID, 4: PUBLIC_KEY}
TRUST_ENTRY = {1: APPLIANCE_ID, 2: PURPOSE, 3: ALG, 4: KID, 5: PUBLIC_KEY}


def entry_lists(fields, most):
    entry = trust_entry if len(fields) == 5 else key_entry
    one = m(entry())
    many = [m(entry(public=sha(bytes([i])))) for i in range(most + 1)]
    return Kind(list, ([], [one], many[:1], many[:most]),
                (many, [0], [""], [b""], [[]], [[one]], [Tag(18, one)], [one, 0]))


class Field(NamedTuple):
    kind: Kind
    need: str = "required"  # or "optional", or "rule": a cross-field rule decides


def maybe(kind):
    return Field(kind, "optional")


def by_rule(kind):
    return Field(kind, "rule")


# Sections 1 to 10 and 4a: record type -> key -> field.
FIELDS = {
    1: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(TIME), 5: Field(TIME),
        6: Field(names(*ROUTES)), 7: Field(PROVENANCE_FIELD), 8: maybe(OPERATOR_ID)},
    2: {2: Field(TEXT_128), 3: Field(TEXT_128), 4: Field(TIME), 5: Field(TEXT_128),
        6: Field(TEXT_128)},
    3: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(names(*ROUTES)), 5: Field(DIGEST),
        6: Field(TIME), 7: Field(DIGEST), 8: Field(SIZE), 9: Field(RECIPIENTS)},
    4: {2: Field(SIGNED_FIELD), 3: Field(CONTENT)},
    5: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(names(*ROUTES)),
        5: Field(names(*FLOWS)), 6: Field(DIGEST), 7: Field(SIZE), 8: Field(TIME),
        9: Field(ATTEMPT), 10: Field(names(*STATUSES)), 11: maybe(REASON_CODE)},
    6: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(names(*ROUTES)), 5: Field(DIGEST),
        6: Field(SIZE), 7: Field(TIME), 8: Field(names(*GATEWAY_OUTCOMES)), 9: by_rule(DIGEST),
        10: maybe(REASON_CODE)},
    7: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(names(*ROUTES)),
        5: Field(names(*INGESTS)), 6: Field(names(*ROUTES)), 7: Field(DIGEST), 8: Field(DIGEST),
        9: Field(DIGEST), 10: Field(TIME), 11: Field(names(*COLLECTION_OUTCOMES)),
        12: by_rule(DIGEST), 13: maybe(REASON_CODE)},
    8: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(APPLIANCE_ID), 5: Field(names(*MODES)),
        6: Field(TIME), 7: Field(DIGEST), 8: Field(DIGEST), 9: Field(DIGEST),
        10: by_rule(OPERATOR_ID)},
    9: {2: Field(UUID7), 3: Field(APPLIANCE_ID), 4: Field(SEQUENCE), 5: Field(TIME),
        6: Field(names(*event_names())), 7: Field(names(*EVIDENCE)), 8: by_rule(UUID7),
        9: by_rule(DIGEST), 10: maybe(REASON_CODE)},
    10: {2: Field(APPLIANCE_ID), 3: Field(names(*ROLE_NAMES)), 4: Field(names(*ENVIRONMENTS)),
         5: Field(SIZE), 6: Field(entry_lists(KEY_ENTRY, 16)),
         7: Field(entry_lists(TRUST_ENTRY, 64)), 8: Field(TIME)},
    11: {2: Field(SIGNED_FIELD), 3: Field(DIGEST), 4: Field(CONTENT)},
}


def good_changes(rtype, key):
    """The changes to the base record, each giving field key an allowed value,
    with whatever the record's rules then need of the other fields."""
    values = FIELDS[rtype][key].kind.good
    plain = [{key: v} for v in values]
    last = 253402300799
    with_rules = {
        (1, 4): [{4: 0}, {4: 1}, {4: last - 1, 5: last}],
        (1, 5): [{4: 0, 5: 1}, {5: last}],
        (3, 4): [{4: "HIGH"}, {4: "LOW", 9: ["LOW"]}],
        (3, 9): [{9: ["HIGH"]}, {4: "LOW", 9: ["LOW"]}, {4: "LOW", 9: ["HIGH", "LOW"]}],
        (5, 4): [{4: "HIGH"}, {4: "LOW", 5: "route-low"}],
        (5, 5): [{5: "route-high"}, {4: "LOW", 5: "route-low"}],
        # The base has no reason, so either status may stand.
        (6, 8): [{8: v, 9: D} for v in GATEWAY_OUTCOMES],
        (7, 4): [{4: "HIGH"}, {4: "LOW", 6: "LOW"}],
        (7, 6): [{6: "HIGH"}, {4: "LOW", 6: "LOW"}],
        (7, 5): [{5: "DIRECT"}, {5: "PROMOTED", 6: "LOW", 12: D}],
        (7, 12): [{12: v, 5: "PROMOTED", 6: "LOW"} for v in DIGEST.good],
        (7, 13): [{13: v, 11: "QUARANTINED"} for v in REASON_CODE.good],
        (8, 5): [{5: "AUTOMATIC"}, {5: "MANUAL", 10: "a"}, {5: "SELECTIVE"}],
        (9, 6): [{6: v, 7: "AUTHENTICATED", 8: TID, 9: D} for v in event_names()],
        (9, 7): [{7: "LOCAL"}, {7: "AUTHENTICATED", 8: TID, 9: D}],
        (9, 9): [{9: v, 7: "AUTHENTICATED", 8: TID} for v in DIGEST.good],
        (10, 3): [{3: v} for v in ROLE_NAMES],
        (11, 3): [{3: sha(v), 4: v} for v in (b"x", b"y")],
        (11, 4): [{4: v, 3: sha(v)} for v in (b"y", bytes(2000))],
    }
    return with_rules.get((rtype, key), plain)


class EveryRecord(Codes):
    """Every signer and every field, record by record."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        # One key. What it is trusted for is up to each test's trust list.
        cls.signer = Signer(tmp.name, "a", "manifest-signing")

    def trusted(self, appliance_id, purpose):
        return self.signer.key._replace(appliance_id=appliance_id, purpose=purpose)

    def signed(self, rtype, **fields):
        return self.signer.sign(changed(self.base(rtype), **fields))

    def base(self, rtype):
        """A valid record with no optional field. Records 4 and 11 embed a
        record signed by this class's key."""
        if rtype == 4:
            manifest = self.signer.sign({**self.base(3), 7: sha(b"x"), 8: 1})
            return {0: 4, 1: 1, 2: manifest, 3: b"x"}
        if rtype == 11:
            return {0: 11, 1: 1, 2: self.signer.sign(self.base(1)), 3: sha(b"x"), 4: b"x"}
        return {
            1: lambda: {0: 1, 1: 1, 2: TID, 3: "control-01", 4: NOW, 5: NOW + 1, 6: "HIGH",
                        7: m(provenance())},
            2: provenance,
            3: lambda: {0: 3, 1: 1, 2: TID, 3: "source-01", 4: "HIGH", 5: D, 6: NOW, 7: D, 8: 1,
                        9: ["HIGH"]},
            5: lambda: {**submission(), 10: "TRANSFER_FAILED"},
            6: lambda: {0: 6, 1: 1, 2: TID, 3: "gateway-01", 4: "LOW", 5: D, 6: 1, 7: NOW,
                        8: "QUARANTINED"},
            7: lambda: {0: 7, 1: 1, 2: TID, 3: "high-drop-01", 4: "HIGH", 5: "DIRECT", 6: "HIGH",
                        7: D, 8: D, 9: D, 10: NOW, 11: "COLLECTED"},
            8: lambda: {0: 8, 1: 1, 2: TID, 3: "low-drop-01", 4: "high-drop-01", 5: "SELECTIVE",
                        6: NOW, 7: D, 8: D, 9: D},
            9: audit,
            10: lambda: appliance(keys=[], trusted=[]),
        }[rtype]()

    def trust_for_embedded(self):
        return (self.trusted("control-01", "authorization-signing"),
                self.trusted("source-01", "manifest-signing"))

    def check(self, rtype, fields):
        return r.check_record(m(fields), rtype, self.trust_for_embedded())

    def refused(self, code, rtype, fields):
        self.rejects(code, r.check_record, m(fields), rtype, self.trust_for_embedded())

    def test_the_tables_cover_every_record(self):
        self.assertEqual(sorted(FIELDS), list(range(1, 12)))
        self.assertEqual(len(event_names()), 25)
        for rtype, fields in FIELDS.items():
            with self.subTest(rtype):
                self.assertEqual(sorted(fields), list(range(2, 2 + len(fields))))
                # The base holds exactly the required fields, and is accepted.
                base = self.base(rtype)
                needed = {k for k, f in fields.items() if f.need == "required"}
                self.assertEqual(set(base) - {0, 1}, needed)
                self.assertEqual(set(self.check(rtype, base)), set(base))

    def test_who_may_sign_what(self):
        # A receipt is tried as each collection: its key's purpose must match.
        variants = [(rtype, {}) for rtype in SIGNED_BY if rtype != 7]
        variants += [(7, {}), (7, {4: "LOW", 6: "LOW"})]
        for rtype, change in variants:
            fields = {**self.base(rtype), **change}
            data = r.encode(self.signer.sign(fields))
            for purpose in ALG_OF:
                trust = (self.trusted(fields[3], purpose),)
                with self.subTest(record=rtype, purpose=purpose, change=change):
                    if purpose not in SIGNED_BY[rtype]:
                        self.rejects("UNTRUSTED_KEY", r.decode, data, rtype, trust)
                    elif rtype == 7 and purpose != "receipt-signing-" + fields[4].lower():
                        self.rejects("ISSUER_MISMATCH", r.decode, data, rtype, trust)
                    else:
                        self.assertEqual(r.decode(data, rtype, trust).fields[3], fields[3])

    def test_who_may_sign_an_embedded_record(self):
        for outer, inner in ((4, 3), (11, 1)):
            item = self.base(outer)
            data = r.encode(m(item))
            issuer = self.base(inner)[3]
            for purpose in ALG_OF:
                trust = (self.trusted(issuer, purpose),)
                with self.subTest(record=outer, purpose=purpose):
                    if purpose in SIGNED_BY[inner]:
                        r.decode(data, outer, trust)
                    else:
                        self.rejects("UNTRUSTED_KEY", r.decode, data, outer, trust)

    def test_one_fitting_entry_counts_whatever_else_the_key_is_trusted_for(self):
        for rtype, allowed in SIGNED_BY.items():
            fields = self.base(rtype)
            data = r.encode(self.signer.sign(fields))
            others = tuple(self.trusted("other-01", p) for p in ALG_OF if p not in allowed)
            with self.subTest(rtype):
                self.rejects("UNTRUSTED_KEY", r.decode, data, rtype, others)
                r.decode(data, rtype, others + (self.trusted(fields[3], allowed[0]),))

    def test_every_signed_record_names_its_signers_appliance(self):
        for rtype, allowed in SIGNED_BY.items():
            data = r.encode(self.signed(rtype))
            with self.subTest(rtype):
                self.rejects("ISSUER_MISMATCH", r.decode, data, rtype,
                             (self.trusted("other-01", allowed[0]),))

    def test_every_field_takes_its_allowed_values(self):
        for rtype, fields in FIELDS.items():
            for key, field in fields.items():
                # Embedded records have their own tests. A package's ciphertext
                # is tied to the signed manifest: test_package and the ceiling
                # test below.
                if field.kind.code != "BAD_VALUE" or (rtype, key) == (4, 3):
                    continue
                changes = good_changes(rtype, key)
                self.assertTrue(changes, (rtype, key))
                for change in changes:
                    record = {**self.base(rtype), **change}
                    with self.subTest(record=rtype, key=key, value=str(change)[:120]):
                        self.assertEqual(self.check(rtype, record)[key], self.expected(record[key]))

    def expected(self, value):
        """What the decoder returns for a field: entries become dicts."""
        if type(value) is list and value and type(value[0]) is Map:
            return [dict(v.pairs) for v in value]
        return value

    def test_every_field_refuses_every_other_value(self):
        for rtype, fields in FIELDS.items():
            base = self.base(rtype)
            for key, field in fields.items():
                for value in field.kind.wrong():
                    with self.subTest(record=rtype, key=key, value=repr(value)[:120]):
                        self.refused(field.kind.code, rtype, {**base, key: value})

    def test_every_field_is_required_or_not(self):
        for rtype, fields in FIELDS.items():
            full = self.base(rtype)
            for key, field in fields.items():
                with self.subTest(record=rtype, key=key):
                    if field.need == "required":
                        self.refused("MISSING_FIELD", rtype,
                                     {k: v for k, v in full.items() if k != key})
                    else:
                        # Absent from the base, which is accepted; and allowed in
                        # a record whose rules ask for it or permit it.
                        self.assertNotIn(key, self.check(rtype, full))
                        for change in good_changes(rtype, key):
                            self.assertIn(key, self.check(rtype, {**full, **change}))

    def test_no_record_takes_another_key(self):
        for rtype, fields in FIELDS.items():
            base = self.base(rtype)
            for key in (len(fields) + 2, len(fields) + 3, 23, 100, 2**64 - 1, -1, -2, "", "2",
                        b"\x02"):
                with self.subTest(record=rtype, key=key):
                    self.refused("UNKNOWN_FIELD", rtype, {**base, key: 0})

    def test_every_record_names_its_type_and_version(self):
        for rtype in FIELDS:
            base = self.base(rtype)
            for other in (0, rtype - 1, rtype + 1, 12, -rtype, str(rtype), bytes([rtype]), [rtype]):
                with self.subTest(record=rtype, type=other):
                    self.refused("WRONG_RECORD", rtype, {**base, 0: other})
            for version in (0, 2, -1, "1", b"\x01", [1], Map(())):
                with self.subTest(record=rtype, version=version):
                    self.refused("UNSUPPORTED_VERSION", rtype, {**base, 1: version})
            for key, code in ((0, "WRONG_RECORD"), (1, "UNSUPPORTED_VERSION")):
                self.refused(code, rtype, {k: v for k, v in base.items() if k != key})

    def test_signed_fields_are_checked_through_the_signature_too(self):
        # One bad value of each field of each signed record, signed and decoded.
        for rtype, allowed in SIGNED_BY.items():
            trust = (self.trusted(self.base(rtype)[3], allowed[0]),)
            for key, field in FIELDS[rtype].items():
                data = r.encode(self.signer.sign({**self.base(rtype), key: Map(((99, 0),))}))
                with self.subTest(record=rtype, key=key):
                    self.rejects(field.kind.code, r.decode, data, rtype, trust)

    def test_embedded_records_are_checked_field_by_field(self):
        for outer, key, inner in ((4, 2, 3), (11, 2, 1)):
            for inner_key, field in FIELDS[inner].items():
                broken = self.signer.sign({**self.base(inner), inner_key: Map(((99, 0),))})
                with self.subTest(record=outer, inner=inner_key):
                    self.refused(field.kind.code, outer, {**self.base(outer), key: broken})
        for inner_key, field in FIELDS[2].items():
            for value in field.kind.wrong():
                broken = m({**provenance(), inner_key: value})
                with self.subTest(inner=inner_key, value=repr(value)[:120]):
                    # Above the record's own limit, step 1 rejects it first.
                    code = "TOO_LARGE" if len(r.encode(broken)) > 1024 else "BAD_VALUE"
                    self.refused(code, 1, {**self.base(1), 7: broken})

    def test_the_parser_ceiling_bounds_ciphertext_and_content(self):
        most = bytes(TOP)
        manifest = self.signer.sign({**self.base(3), 7: sha(most), 8: TOP})
        self.check(4, {**self.base(4), 2: manifest, 3: most})
        self.refused("BAD_VALUE", 4, {**self.base(4), 3: most + b"\0"})
        self.check(11, {**self.base(11), 3: sha(most), 4: most})
        self.refused("BAD_VALUE", 11, {**self.base(11), 4: most + b"\0"})


class EveryEntry(Codes):
    """Record 10's key and trust entries, field by field."""

    ROLE_THAT = {  # purpose -> a role that holds it, and one that trusts it
        "authorization-signing": ("CONTROL", "SOURCE"),
        "manifest-signing": ("SOURCE", "HIGH-GATEWAY"),
        "receipt-signing-high": ("HIGH-DROP", "CONTROL"),
        "receipt-signing-low": ("LOW-DROP", "CONTROL"),
        "promotion-signing": ("LOW-DROP", "HIGH-DROP"),
        "recipient-high": (None, "SOURCE"),
        "recipient-low": (None, "SOURCE"),
    }
    # list key in record 10 -> entry table and an entry that CONTROL may list
    LISTS = {6: (KEY_ENTRY, key_entry()), 7: (TRUST_ENTRY, trust_entry())}

    def record(self, listed, entry, role="CONTROL"):
        return m({**appliance(role, [], []), listed: [m(entry)]})

    def accepted(self, listed, entry, role="CONTROL"):
        self.assertEqual(r.check_record(self.record(listed, entry, role), 10, ())[listed], [entry])

    def refused(self, code, listed, entry, role="CONTROL"):
        self.rejects(code, r.check_record, self.record(listed, entry, role), 10, ())

    def test_every_field_is_required(self):
        for listed, (table, good) in self.LISTS.items():
            self.assertEqual(sorted(good), sorted(table))
            self.accepted(listed, good)
            for key in table:
                with self.subTest(list=listed, key=key):
                    self.refused("MISSING_FIELD", listed,
                                 {k: v for k, v in good.items() if k != key})
            self.refused("MISSING_FIELD", listed, {})

    def test_no_entry_takes_another_key(self):
        for listed, (table, good) in self.LISTS.items():
            for key in (0, len(table) + 1, len(table) + 2, 100, -1, "", "1", b"\x01"):
                with self.subTest(list=listed, key=key):
                    self.refused("UNKNOWN_FIELD", listed, {**good, key: 0})

    def test_every_field_refuses_every_other_value(self):
        for listed, (table, good) in self.LISTS.items():
            for key, kind in table.items():
                for value in kind.wrong():
                    with self.subTest(list=listed, key=key, value=repr(value)[:120]):
                        self.refused("BAD_VALUE", listed, {**good, key: value})

    def test_every_field_takes_its_allowed_values(self):
        for appliance_id in APPLIANCE_ID.good:
            self.accepted(7, trust_entry(who=appliance_id))
        for public in PUBLIC_KEY.good:
            self.accepted(6, key_entry(public=public))
            self.accepted(7, trust_entry(public=public))
        self.assertEqual(set(self.ROLE_THAT), set(ALG_OF))
        for purpose, (holds, trusts) in self.ROLE_THAT.items():
            with self.subTest(purpose):
                if holds:
                    self.accepted(6, key_entry(purpose, ALG_OF[purpose]), holds)
                self.accepted(7, trust_entry(purpose, ALG_OF[purpose]), trusts)

    def test_every_purpose_has_one_algorithm(self):
        for purpose, (holds, trusts) in self.ROLE_THAT.items():
            for alg in ALGS:
                if alg == ALG_OF[purpose]:
                    continue
                with self.subTest(purpose=purpose, alg=alg):
                    if holds:
                        self.refused("INCONSISTENT", 6, key_entry(purpose, alg), holds)
                    self.refused("INCONSISTENT", 7, trust_entry(purpose, alg), trusts)

    def test_kid_is_derived_in_both_lists(self):
        for listed, (table, good) in self.LISTS.items():
            kid = good[len(table) - 1]
            for wrong in (bytes(16), kid[:15] + bytes([kid[15] ^ 1]), kid[::-1]):
                with self.subTest(list=listed, kid=wrong.hex()):
                    self.refused("INCONSISTENT", listed, {**good, len(table) - 1: wrong})

    def test_one_public_key_may_serve_two_purposes(self):
        # The rule is on (purpose, kid), not on the kid.
        both = [key_entry("receipt-signing-low"), key_entry("promotion-signing")]
        trusted = [trust_entry(p, who=who) for who, p in (
            ("low-drop-01", "receipt-signing-low"), ("low-drop-01", "promotion-signing"),
            ("source-01", "manifest-signing"))]
        fields = r.decode(r.encode(m(appliance("LOW-DROP", both, []))), 10).fields
        self.assertEqual(fields[6], both)
        fields = r.decode(r.encode(m(appliance("HIGH-DROP", [], trusted))), 10).fields
        self.assertEqual(fields[7], trusted)
        # The same pair twice is refused, wherever the two entries stand.
        for listed, entries in ((6, both + both[:1]), (7, trusted + trusted[:1])):
            role = "LOW-DROP" if listed == 6 else "HIGH-DROP"
            value = {**appliance(role, [], []), listed: [m(e) for e in entries]}
            self.rejects("INCONSISTENT", r.check_record, m(value), 10, ())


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

    def test_other_sizes_never_reach_openssl(self):
        public, message, signature = r.KAT_PUBLIC, r.KAT_MESSAGE, r.KAT_SIGNATURE
        with mock.patch.object(r.subprocess, "run") as run:
            for args in ((public[:31], message, signature), (public + b"\0", message, signature),
                         (public, b"", signature), (public, message, signature[:63]),
                         (public, message, signature + b"\0")):
                self.assertRaises(r.ToolError, r.ed25519_verifies, *args)
        run.assert_not_called()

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

    def test_anything_but_a_list_is_refused(self):
        for listed in (0, 1, True, 1.5, "", "trust", {"a": 1}):
            with self.subTest(repr(listed)):
                self.assertRaises(r.BadFile, r.load_trust, listed)

    def test_small_order_keys(self):
        # Written out here, as in internal/crypto/sign_test.go, and not taken
        # from the decoder: a wrong or missing entry there must fail.
        encodings = (
            "0000000000000000000000000000000000000000000000000000000000000000",  # 0
            "0100000000000000000000000000000000000000000000000000000000000000",  # 1
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # p - 1
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # p
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")  # p + 1
        self.assertEqual(r.SMALL_ORDER, frozenset(encodings))
        for text in encodings:
            for sign in (0, 0x80):
                public = hx(text)[:31] + bytes([hx(text)[31] | sign])
                with self.subTest(public.hex()):
                    with self.assertRaisesRegex(r.BadFile, "small order"):
                        r.load_trust([self.entry(public)])

    def test_why_small_order_keys_are_refused(self):
        # openssl accepts this signature, made with no private key.
        identity = b"\x01" + bytes(31)
        self.assertTrue(r.ed25519_verifies(identity, b"anything", identity + bytes(32)))
        with self.assertRaisesRegex(r.BadFile, "small order"):
            r.load_trust([self.entry(identity)])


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

    def test_every_valid_profile_item_is_under_the_parser_ceiling(self):
        doc = self.doc("cbor-profile")
        with mock.patch.object(r, "CEILING", 0):
            problems = r.check_file(r.VECTORS / "cbor-profile.json")[1]
        for vector in doc["valid"]:
            mine = [p for p in problems if f"valid {vector['name']!r}:" in p]
            self.assertEqual(len(mine), 1, vector["name"])
            self.assertIn("TOO_LARGE", mine[0])

    def test_the_fewest_vectors_a_file_may_hold(self):
        for name in r.CHECKERS:
            least = 1 if name == r.PROFILE_FILE else 3
            doc = self.doc(name)
            doc.update(valid=doc["valid"][:least], invalid=doc["invalid"][:least])
            with self.subTest(name):
                self.assertEqual(self.problems(name, doc), [])
                for group in ("valid", "invalid"):
                    short = {**doc, group: doc[group][:least - 1]}
                    self.assertIn(f"{group}: fewer than {least} vectors",
                                  self.problems(name, short)[0])

    def test_a_group_that_is_not_a_list_is_a_disagreement(self):
        for value in (0, 5, 1.5, True, None, "abcdef", {"a": 1, "b": 2, "c": 3}):
            for group in ("valid", "invalid"):
                doc = self.doc("manifest")
                doc[group] = value
                with self.subTest(group=group, value=value):
                    self.assertIn(f"{group}: fewer than 3 vectors",
                                  self.problems("manifest", doc)[0])

    def test_no_vector_checked_is_never_ok(self):
        with mock.patch.object(r, "check_directory", return_value=(0, [])):
            status, output = run_main(self.dir)
        self.assertEqual(status, 1)
        self.assertIn("FAIL: 0 disagreement(s), 0 vector(s) checked", output)
        self.assertNotIn("ok:", output)

    def test_what_a_failure_says(self):
        doc = self.doc("manifest")
        doc["invalid"][0]["error"] = "REJECTED"
        self.assertIn("unknown error code 'REJECTED'", self.problems("manifest", doc)[0])
        (self.dir / "manifest.json").write_bytes(b"{")
        self.assertIn("manifest.json: cannot read:",
                      r.check_file(self.dir / "manifest.json")[1][0])
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            self.assertEqual(r.main(["refdecode", "a", "b"]), 2)
        self.assertIn("python3 -I tools/refdecode.py [VECTOR_DIR]", out.getvalue())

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
