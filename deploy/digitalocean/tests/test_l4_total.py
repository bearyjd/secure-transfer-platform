"""Offline tests: with a real token, a listing reply without meta.total is refused.

DigitalOcean's listings carry meta.total, and Api.pages uses it to tell a whole
listing from one cut short. A reply without it cannot be checked, so with a real
token it is an error, never a listing (owner's decision 40, docs/requests/T-130.md
choice 20). Only under the token of the offline tests may a stand-in leave it out.

The API is a stand-in; the "real" token here is made up and no provider issued it.
"""
import io
import json
import pathlib
import re
import socket
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import account  # noqa: E402
import inventory  # noqa: E402
import leftovers  # noqa: E402
import reaper  # noqa: E402

TEST_TOKEN = "fake-token-for-offline-tests-40d0"
REAL_TOKEN = "dop_v1_" + "cd" * 32
RUN = "0a1b2c3d"
ENVIRONMENT = "stp-vtest"
REAPED = "stp-reaped"
VPC = "0f0e0d0c-default-vpc"
EXPIRES = "2026-12-01T10:20:30Z"
PAST = "stp-expires:20200101T000000Z"
NOW = 1_800_000_000
MEMBERS = {"/v2/droplets": "droplets", "/v2/vpcs": "vpcs", "/v2/firewalls": "firewalls",
           "/v2/account/keys": "ssh_keys", "/v2/tags": "tags"}
_real_socket = socket.socket


def setUpModule():
    def refuse(*_args, **_kwargs):
        raise AssertionError("a test of the listing total tried to use the network")

    socket.socket = refuse


def tearDownModule():
    socket.socket = _real_socket


class Account:
    """An account whose listings leave out meta.total for the members in `bare`.

    `meta` says what a bare reply carries in its place: nothing at all, or a
    meta member that holds no total.
    """

    def __init__(self, token, bare=(), meta=None):
        self.token = token
        self.bare = set(bare)
        self.meta = meta
        self.droplets = [{"id": 7, "name": "other", "tags": []}]
        self.vpcs = [{"id": VPC, "name": "default-nyc3", "region": "nyc3", "default": True}]
        self.firewalls = []
        self.ssh_keys = [{"id": 11, "name": "owner laptop"}]
        self.tags = [{"name": f"stp-env:{ENVIRONMENT}", "resources": {"count": 0}}]
        self.requests = []

    def __call__(self, method, url, headers):
        parts = urllib.parse.urlsplit(url)
        self.requests.append((method, parts.path))
        assert parts.netloc == "api.digitalocean.com"
        assert headers["Authorization"] == f"Bearer {self.token}"
        if method != "GET":
            return reaper.Response(204, b"")
        if parts.path == f"/v2/vpcs/{VPC}":
            return reaper.Response(200, json.dumps({"vpc": {"id": VPC}}).encode())
        member = MEMBERS[parts.path]
        items = getattr(self, member)
        body = {member: items, "links": {}}
        if member not in self.bare:
            body["meta"] = {"total": len(items)}
        elif self.meta is not None:
            body["meta"] = self.meta
        return reaper.Response(200, json.dumps(body).encode())

    def changed(self):
        return [request for request in self.requests if request[0] != "GET"]


def pages(*bodies):
    """A transport that serves these bodies as the pages of one droplet listing."""
    def transport(_method, url, _headers):
        number = int(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("page", ["1"])[0])
        body = dict(bodies[number - 1])
        if number < len(bodies):
            body["links"] = {"pages": {"next": f"{reaper.DROPLETS}?page={number + 1}"}}
        return reaper.Response(200, json.dumps(body).encode())
    return transport


def droplet(number):
    return {"id": number, "name": f"droplet-{number}", "tags": []}


class Pages(unittest.TestCase):
    """Api.pages itself."""

    def listing(self, token, *bodies):
        return reaper.Api(pages(*bodies), token).droplets("stp-env:x")

    def test_a_real_token_refuses_a_reply_without_a_total(self):
        for name, body in (("no meta", {"droplets": [droplet(1)]}),
                           ("empty meta", {"droplets": [droplet(1)], "meta": {}}),
                           ("meta null", {"droplets": [droplet(1)], "meta": None}),
                           ("meta is a list", {"droplets": [droplet(1)], "meta": ["total", 1]}),
                           ("meta is a number", {"droplets": [droplet(1)], "meta": 1}),
                           ("total elsewhere", {"droplets": [droplet(1)], "total": 1,
                                                "meta": {"count": 1}}),
                           ("empty listing", {"droplets": []})):
            with self.subTest(name):
                with self.assertRaises(reaper.ReaperError) as caught:
                    self.listing(REAL_TOKEN, body)
                self.assertIn("total", str(caught.exception))
                self.assertNotIn(REAL_TOKEN, str(caught.exception))

    def test_a_real_token_needs_the_total_on_every_page(self):
        with_total = {"droplets": [droplet(1)], "meta": {"total": 2}}
        without = {"droplets": [droplet(2)]}
        for name, bodies in (("the second has none", (with_total, without)),
                             ("the first has none", ({"droplets": [droplet(1)]},
                                                     {"droplets": [droplet(2)],
                                                      "meta": {"total": 2}}))):
            with self.subTest(name):
                with self.assertRaises(reaper.ReaperError) as caught:
                    self.listing(REAL_TOKEN, *bodies)
                self.assertIn("total", str(caught.exception))

    def test_a_real_token_accepts_a_listing_that_carries_its_total(self):
        one = self.listing(REAL_TOKEN, {"droplets": [droplet(1)], "meta": {"total": 1}})
        self.assertEqual([d.id for d in one], [1])
        two = self.listing(REAL_TOKEN, {"droplets": [droplet(1)], "meta": {"total": 2}},
                           {"droplets": [droplet(2)], "meta": {"total": 2}})
        self.assertEqual([d.id for d in two], [1, 2])
        self.assertEqual(self.listing(REAL_TOKEN, {"droplets": [], "meta": {"total": 0}}), [])

    def test_a_real_token_still_refuses_a_total_that_disagrees_or_is_no_count(self):
        for total in (2, "1", True, None, -1, 1.0):
            with self.subTest(total=total):
                with self.assertRaises(reaper.ReaperError):
                    self.listing(REAL_TOKEN, {"droplets": [droplet(1)], "meta": {"total": total}})

    def test_the_stand_ins_of_the_offline_tests_may_leave_the_total_out(self):
        for body in ({"droplets": [droplet(1)]}, {"droplets": [droplet(1)], "meta": {}}):
            with self.subTest(body=body):
                self.assertEqual([d.id for d in self.listing(TEST_TOKEN, body)], [1])

    def test_only_the_whole_test_prefix_marks_a_test_token(self):
        for token in ("fake-token-for-offline-tests", "Fake-token-for-offline-tests-40d0",
                      "xfake-token-for-offline-tests-40d0", "not-the-test-prefix-abc", "t", ""):
            with self.subTest(token):
                with self.assertRaises(reaper.ReaperError):
                    self.listing(token, {"droplets": [droplet(1)]})

    def test_the_test_prefix_is_the_one_the_scripts_use(self):
        lib = (pathlib.Path(reaper.__file__).resolve().parent / "lib.sh").read_text()
        (prefix,) = re.findall(r"(?m)^TEST_TOKEN_PREFIX=(\S+)$", lib)
        self.assertEqual(reaper.TEST_TOKEN_PREFIX, prefix)
        self.assertTrue(TEST_TOKEN.startswith(prefix))


class Programs(unittest.TestCase):
    """Every program that lists the account, given a reply without a total."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-total-")
        self.addCleanup(scratch.cleanup)
        self.dir = pathlib.Path(scratch.name)

    def run_program(self, main, api, *argv):
        out = io.StringIO()
        status = main(list(argv), {"DIGITALOCEAN_TOKEN": api.token}, api, out)
        text = out.getvalue()
        self.assertNotIn(api.token, text, "the token was printed")
        return status, text

    def before(self, api):
        return self.run_program(
            inventory.main, api, "before", "--environment", ENVIRONMENT, "--run", RUN,
            "--expires-at", EXPIRES, "--region", "nyc3", "--expected-default-vpc", VPC,
            "--expected-droplets", "1", "--out", str(self.dir / "before.json"))

    def refused(self, status, text, api):
        self.assertEqual(status, 1, text)
        self.assertIn("total", text)
        self.assertEqual(api.changed(), [], "something was changed after a refused listing")

    def test_the_reaper_deletes_nothing(self):
        for meta in (None, {}):
            with self.subTest(meta=meta):
                api = Account(REAL_TOKEN, bare=["droplets"], meta=meta)
                api.droplets = [{"id": 8, "name": "expired", "tags": [f"stp-env:{REAPED}", PAST]}]
                out = io.StringIO()
                status = reaper.main(["--environment", REAPED, "--apply"],
                                     environ={"DIGITALOCEAN_TOKEN": REAL_TOKEN}, transport=api,
                                     clock=lambda: NOW, out=out)
                self.assertNotIn(REAL_TOKEN, out.getvalue())
                self.refused(status, out.getvalue(), api)

    def test_the_inventory_records_nothing(self):
        for member in MEMBERS.values():
            with self.subTest(member):
                api = Account(REAL_TOKEN, bare=[member])
                status, text = self.before(api)
                self.refused(status, text, api)
                self.assertFalse((self.dir / "before.json").exists(),
                                 "a record was written from a listing without a total")

    def test_the_inventory_after_a_run_is_an_error_not_a_pass(self):
        whole = Account(REAL_TOKEN)
        self.assertEqual(self.before(whole)[0], 0)
        for member in MEMBERS.values():
            with self.subTest(member):
                api = Account(REAL_TOKEN, bare=[member])
                status, text = self.run_program(
                    inventory.main, api, "after", "--before", str(self.dir / "before.json"),
                    "--out", str(self.dir / "after.json"))
                self.refused(status, text, api)
                self.assertNotIn("as it was", text)

    def test_the_inventory_list_is_refused(self):
        api = Account(REAL_TOKEN, bare=["tags"])
        self.refused(*self.run_program(inventory.main, api, "list"), api)

    def test_the_leftover_check_reports_nothing_as_gone_and_deletes_no_tag(self):
        for member in MEMBERS.values():
            with self.subTest(member):
                api = Account(REAL_TOKEN, bare=[member])
                status, text = self.run_program(
                    leftovers.main, api, "--environment", ENVIRONMENT, "--run", RUN,
                    "--expires-at", EXPIRES, "--account-vpc", VPC, "--apply")
                self.refused(status, text, api)

    def test_the_account_check_names_no_vpc_and_finds_no_run_gone(self):
        api = Account(REAL_TOKEN, bare=["vpcs"])
        status, text = self.run_program(account.main, api, "anchor", "nyc3")
        self.refused(status, text, api)
        self.assertNotIn(VPC, text)
        api = Account(REAL_TOKEN, bare=["droplets"])
        self.refused(*self.run_program(account.main, api, "none-left", RUN), api)

    def test_with_totals_a_real_token_passes_every_program(self):
        api = Account(REAL_TOKEN)
        self.assertEqual(self.before(api)[0], 0)
        self.assertEqual(self.run_program(inventory.main, api, "list")[0], 0)
        self.assertEqual(self.run_program(account.main, api, "anchor", "nyc3"), (0, VPC + "\n"))
        self.assertEqual(self.run_program(account.main, api, "none-left", RUN)[0], 0)
        self.assertEqual(self.run_program(
            leftovers.main, api, "--environment", ENVIRONMENT, "--run", RUN,
            "--expires-at", EXPIRES, "--account-vpc", VPC)[0], 0)

    def test_under_the_test_token_the_programs_accept_a_stand_in_without_totals(self):
        api = Account(TEST_TOKEN, bare=MEMBERS.values())
        self.assertEqual(self.before(api)[0], 0)
        self.assertEqual(self.run_program(account.main, api, "anchor", "nyc3"), (0, VPC + "\n"))
        self.assertEqual(self.run_program(account.main, api, "none-left", RUN)[0], 0)


if __name__ == "__main__":
    unittest.main()
