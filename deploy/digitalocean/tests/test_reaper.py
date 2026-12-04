"""Offline tests of the reaper, with a fake transport and a fixed clock.

    python3 -B -m unittest discover -s deploy/digitalocean/tests

Sockets are disabled for the whole module: a test that reached for the network
would fail.
"""
import contextlib
import datetime
import importlib.util
import io
import json
import pathlib
import socket
import sys
import unittest
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("reaper", HERE.parent / "reaper.py")
reaper = importlib.util.module_from_spec(spec)
sys.modules["reaper"] = reaper
spec.loader.exec_module(reaper)

TOKEN = "fake-token-for-offline-tests-5b1e"
NOW = datetime.datetime(2030, 1, 1, 12, 0, 0, tzinfo=datetime.timezone.utc).timestamp()
ENV = "stp-env:stp-vtest"
PAST = "stp-expires:20300101T115959Z"
FUTURE = "stp-expires:20300101T120001Z"
_real_socket = socket.socket


def setUpModule():
    def refuse(*_args, **_kwargs):
        raise AssertionError("a reaper test tried to use the network")

    socket.socket = refuse


def tearDownModule():
    socket.socket = _real_socket


def droplet(number, *tags, name=None):
    return {"id": number, "name": name or f"droplet-{number}", "tags": list(tags)}


class FakeApi:
    """Serves droplet pages and records every request."""

    def __init__(self, *pages, deletes=None, next_links=None, list_replies=None, total=None):
        self.pages = pages or ([],)
        self.total = total
        self.deletes = deletes or {}
        self.next_links = next_links or {}
        self.list_replies = list_replies or {}
        self.requests = []

    def __call__(self, method, url, headers):
        self.requests.append((method, url, dict(headers)))
        if len(self.requests) > 500:     # end a runaway listing, so it fails
            raise RuntimeError("too many requests")
        parts = urllib.parse.urlsplit(url)
        if method == "DELETE":
            number = int(parts.path.rsplit("/", 1)[1])
            reply = self.deletes.get(number, 204)
            if isinstance(reply, Exception):
                raise reply
            if isinstance(reply, int):
                return reaper.Response(reply, b"" if reply == 204 else b'{"message": "no"}')
            return reply
        number = int(urllib.parse.parse_qs(parts.query).get("page", ["1"])[0])
        if number in self.list_replies:
            reply = self.list_replies[number]
            if isinstance(reply, Exception):
                raise reply
            return reply
        links = {}
        if number in self.next_links:
            links = {"pages": {"next": self.next_links[number]}}
        elif number < len(self.pages):
            links = {"pages": {"next":
                     f"{reaper.DROPLETS}?page={number + 1}&per_page=200&tag_name={ENV}"}}
        body = {"droplets": self.pages[number - 1], "links": links}
        if self.total is not None:
            body["meta"] = {"total": self.total}
        return reaper.Response(200, json.dumps(body).encode())

    @property
    def deleted(self):
        return [int(url.rsplit("/", 1)[1]) for method, url, _ in self.requests
                if method == "DELETE"]


class Case(unittest.TestCase):
    def run_reaper(self, api, *argv, token=TOKEN):
        out = io.StringIO()
        environ = {} if token is None else {"DIGITALOCEAN_TOKEN": token}
        status = reaper.main(list(argv), environ=environ, transport=api,
                             clock=lambda: NOW, out=out)
        text = out.getvalue()
        if token:
            self.assertNotIn(token, text, "the token was printed")
        return status, text


class Selection(Case):
    def test_deletes_only_expired_droplets_of_this_environment(self):
        api = FakeApi([
            droplet(1, ENV, PAST),
            droplet(2, ENV, FUTURE),
            droplet(3, "stp-env:other", PAST),
            droplet(4, PAST),
            droplet(5),
            droplet(6, "stp-env:stp-vtest-2", PAST),
            droplet(7, "STP-ENV:STP-VTEST", PAST),
            droplet(8, ENV, "stp-expires:20200101T000000Z", "unrelated"),
        ])
        status, text = self.run_reaper(api, "--apply")
        self.assertEqual(api.deleted, [1, 8])
        self.assertEqual(status, 0, text)
        self.assertIn("expired=2 deleted=2 active=1 invalid=0 errors=0 ignored=5", text)

    def test_asks_only_for_the_environment_tag(self):
        api = FakeApi([])
        self.run_reaper(api, "--environment", "other-env")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(api.requests[0][1]).query)
        self.assertEqual(query, {"tag_name": ["stp-env:other-env"], "per_page": ["200"]})

    def test_environment_argument_selects_that_environment_only(self):
        api = FakeApi([droplet(1, ENV, PAST), droplet(2, "stp-env:other-env", PAST)])
        self.run_reaper(api, "--environment", "other-env", "--apply")
        self.assertEqual(api.deleted, [2])

    def test_expiry_exactly_now_is_not_yet_past(self):
        api = FakeApi([droplet(1, ENV, "stp-expires:20300101T120000Z")])
        status, _ = self.run_reaper(api, "--apply")
        self.assertEqual((status, api.deleted), (0, []))

    def test_uses_the_injected_clock(self):
        api = FakeApi([droplet(1, ENV, FUTURE)])
        out = io.StringIO()
        reaper.main(["--apply"], environ={"DIGITALOCEAN_TOKEN": TOKEN}, transport=api,
                    clock=lambda: NOW + 2, out=out)
        self.assertEqual(api.deleted, [1])

    def test_nothing_to_do(self):
        status, text = self.run_reaper(FakeApi([]), "--apply")
        self.assertEqual(status, 0, text)
        self.assertIn("deleted=0", text)
        self.assertIn("removes droplets only", text)


class BadExpiry(Case):
    BAD = {
        "missing": [],
        "empty": ["stp-expires:"],
        "no value": ["stp-expires"],
        "not a time": ["stp-expires:tomorrow"],
        "epoch seconds": ["stp-expires:1000000000"],
        "no zone": ["stp-expires:20200101T000000"],
        "trailing text": ["stp-expires:20200101T000000Z-x"],
        "other case prefix": ["STP-Expires:20200101T000000Z"],
        "other case value": ["stp-expires:20200101t000000z"],
        "month 13": ["stp-expires:20201301T000000Z"],
        "30 February": ["stp-expires:20200230T000000Z"],
        "hour 25": ["stp-expires:20200101T250000Z"],
        "two past": ["stp-expires:20200101T000000Z", "stp-expires:20200102T000000Z"],
        "past and future": ["stp-expires:20200101T000000Z", FUTURE],
        "good and bad": [PAST, "stp-expires:never"],
        "good and other case": [PAST, "STP-Expires:20400101T000000Z"],
    }

    def test_each_is_reported_kept_and_fails_the_run(self):
        for name, tags in self.BAD.items():
            with self.subTest(name):
                api = FakeApi([droplet(9, ENV, *tags)])
                status, text = self.run_reaper(api, "--apply")
                self.assertEqual(api.deleted, [])
                self.assertEqual(status, 1, text)
                self.assertRegex(text, r"INVALID +id=9 .*not deleted")

    def test_bad_one_does_not_protect_the_expired_ones(self):
        api = FakeApi([droplet(1, ENV), droplet(2, ENV, PAST)])
        status, _ = self.run_reaper(api, "--apply")
        self.assertEqual((status, api.deleted), (1, [2]))

    def test_reported_in_a_dry_run_too(self):
        status, text = self.run_reaper(FakeApi([droplet(1, ENV)]))
        self.assertEqual(status, 1, text)


class DryRun(Case):
    def test_is_the_default_and_sends_no_delete(self):
        api = FakeApi([droplet(1, ENV, PAST)])
        status, text = self.run_reaper(api)
        self.assertEqual(status, 0, text)
        self.assertEqual([m for m, _, _ in api.requests], ["GET"])
        self.assertIn("would delete (dry run)", text)
        self.assertIn("mode: dry run", text)

    def test_apply_cannot_be_abbreviated(self):
        api = FakeApi([droplet(1, ENV, PAST)])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.run_reaper(api, "--app")
        self.assertEqual(api.requests, [])


class Pagination(Case):
    def test_follows_every_page_before_deleting(self):
        api = FakeApi([droplet(1, ENV, PAST)], [droplet(2, ENV, FUTURE)],
                      [droplet(3, ENV, PAST), droplet(1, ENV, PAST)])
        status, text = self.run_reaper(api, "--apply")
        self.assertEqual(status, 0, text)
        self.assertEqual([m for m, _, _ in api.requests],
                         ["GET", "GET", "GET", "DELETE", "DELETE"])
        self.assertEqual(api.deleted, [1, 3])

    def test_a_listing_shorter_than_its_total_deletes_nothing(self):
        api = FakeApi([droplet(1, ENV, PAST)], [droplet(2, ENV, PAST)], total=5)
        status, text = self.run_reaper(api, "--apply")
        self.assertEqual(status, 1, text)
        self.assertEqual(api.deleted, [])
        self.assertIn("nothing deleted", text)

    def test_a_listing_that_matches_its_total_is_used_once_duplicates_are_gone(self):
        api = FakeApi([droplet(1, ENV, PAST)], [droplet(3, ENV, PAST), droplet(1, ENV, PAST)],
                      total=2)
        status, text = self.run_reaper(api, "--apply")
        self.assertEqual(status, 0, text)
        self.assertEqual(api.deleted, [1, 3])

    def test_refuses_a_next_page_anywhere_else(self):
        for link in ("https://example.invalid/v2/droplets?page=2",
                     "http://api.digitalocean.com/v2/droplets?page=2",
                     "https://api.digitalocean.com.example.invalid/v2/droplets?page=2",
                     "https://user@api.digitalocean.com/v2/droplets?page=2",
                     "https://api.digitalocean.com:8443/v2/droplets?page=2",
                     "/v2/droplets?page=2"):
            with self.subTest(link):
                api = FakeApi([droplet(1, ENV, PAST)], next_links={1: link})
                status, text = self.run_reaper(api, "--apply")
                self.assertEqual(status, 1, text)
                self.assertEqual(len(api.requests), 1, "the token left the API host")
                self.assertIn("nothing deleted", text)

    def test_stops_on_a_loop(self):
        first = f"{reaper.DROPLETS}?page=1"
        api = FakeApi([droplet(1, ENV, PAST)], next_links={1: first})
        status, text = self.run_reaper(api, "--apply")
        self.assertEqual(status, 1, text)
        self.assertEqual(api.deleted, [])
        self.assertLess(len(api.requests), 5)

    def test_stops_after_too_many_pages(self):
        links = {n: f"{reaper.DROPLETS}?page={n + 1}" for n in range(1, 200)}
        api = FakeApi(*[[] for _ in range(200)], next_links=links)
        status, _ = self.run_reaper(api, "--apply")
        self.assertEqual((status, len(api.requests)), (1, reaper.MAX_PAGES))


class ListingErrors(Case):
    def test_a_failure_on_any_page_deletes_nothing(self):
        replies = {
            "unauthorized": reaper.Response(401, b'{"message": "Unable to authenticate"}'),
            "rate limited": reaper.Response(429, b'{"message": "slow down"}'),
            "server error": reaper.Response(500, b"<html>oops</html>"),
            "redirect": reaper.Response(302, b""),
            "not json": reaper.Response(200, b"nope"),
            "no droplets key": reaper.Response(200, b"{}"),
            "droplets not a list": reaper.Response(200, b'{"droplets": 3}'),
            "id not a number": reaper.Response(
                200, b'{"droplets": [{"id": "1/../2", "name": "x", "tags": []}]}'),
            "id a boolean": reaper.Response(
                200, b'{"droplets": [{"id": true, "name": "x", "tags": []}]}'),
            "tags not a list": reaper.Response(
                200, b'{"droplets": [{"id": 4, "name": "x", "tags": "stp-env:stp-vtest"}]}'),
            "links not an object": reaper.Response(200, b'{"droplets": [], "links": [1]}'),
            "connection lost": OSError("connection reset"),
            "timeout": TimeoutError("timed out"),
        }
        for name, reply in replies.items():
            for page in (1, 2):
                with self.subTest(name, page=page):
                    api = FakeApi([droplet(1, ENV, PAST)], [droplet(2, ENV, PAST)],
                                  list_replies={page: reply})
                    status, text = self.run_reaper(api, "--apply")
                    self.assertEqual(status, 1, text)
                    self.assertEqual(api.deleted, [])
                    self.assertIn("nothing deleted", text)


class DeleteErrors(Case):
    def test_one_failure_is_reported_and_the_rest_still_happen(self):
        for failure in (403, 422, 500, OSError("reset")):
            with self.subTest(failure=failure):
                api = FakeApi([droplet(1, ENV, PAST), droplet(2, ENV, PAST)],
                              deletes={1: failure})
                status, text = self.run_reaper(api, "--apply")
                self.assertEqual(status, 1, text)
                self.assertEqual(api.deleted, [1, 2])
                self.assertIn("deleted=1", text)
                self.assertIn("errors=1", text)

    def test_already_gone_is_not_an_error(self):
        api = FakeApi([droplet(1, ENV, PAST)], deletes={1: 404})
        status, text = self.run_reaper(api, "--apply")
        self.assertEqual(status, 0, text)
        self.assertIn("already gone", text)

    def test_only_single_droplets_are_deleted(self):
        api = FakeApi([droplet(1, ENV, PAST)])
        self.run_reaper(api, "--apply")
        for method, url, _ in api.requests:
            if method == "DELETE":
                self.assertEqual(url, f"{reaper.DROPLETS}/1")
                self.assertNotIn("tag_name", url)


class Token(Case):
    def test_sent_as_a_header_to_the_api_host_only(self):
        api = FakeApi([droplet(1, ENV, PAST)])
        self.run_reaper(api, "--apply")
        for _, url, headers in api.requests:
            self.assertEqual(urllib.parse.urlsplit(url).netloc, reaper.API_HOST)
            self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
            self.assertNotIn(TOKEN, url)

    def test_never_printed_whatever_comes_back(self):
        echo = json.dumps({"message": f"bad token {TOKEN}"}).encode()
        cases = [
            FakeApi(list_replies={1: reaper.Response(401, echo)}),
            FakeApi(list_replies={1: RuntimeError(f"headers were Bearer {TOKEN}")}),
            FakeApi([droplet(1, ENV, PAST, name=f"x {TOKEN}")]),
            FakeApi([droplet(1, ENV, PAST)], deletes={1: reaper.Response(500, echo)}),
            FakeApi([droplet(1, ENV, PAST)], deletes={1: ValueError(TOKEN)}),
            FakeApi([droplet(1, ENV, PAST)], next_links={1: f"https://x.invalid/{TOKEN}"}),
        ]
        for number, api in enumerate(cases):
            with self.subTest(number):
                _, text = self.run_reaper(api, "--apply")   # asserts the token is absent
                self.assertIn("[token]", text)

    def test_names_from_the_api_cannot_forge_lines(self):
        api = FakeApi([droplet(1, ENV, PAST, name="x\nreaper: deleted=0\x1b[2J" + "y" * 500)])
        _, text = self.run_reaper(api)
        self.assertNotIn("\x1b", text)
        self.assertEqual(len([l for l in text.splitlines() if l.startswith("reaper: deleted")]), 0)
        self.assertIn("would delete", text)

    def test_refuses_without_a_usable_token(self):
        for token in (None, "", "two words", "line\nbreak"):
            with self.subTest(token=token):
                api = FakeApi([droplet(1, ENV, PAST)])
                out = io.StringIO()
                environ = {} if token is None else {"DIGITALOCEAN_TOKEN": token}
                status = reaper.main(["--apply"], environ=environ, transport=api, out=out)
                self.assertEqual((status, api.requests), (2, []))
                self.assertIn("refusing", out.getvalue())


class Arguments(Case):
    def test_refuses_a_bad_environment_name(self):
        for name in ("", "a", "Prod", "stp vtest", "x/y", "stp-vtest-", "a" * 25,
                     "stp-vtest&x=1"):
            with self.subTest(name):
                api = FakeApi([droplet(1, ENV, PAST)])
                status, _ = self.run_reaper(api, "--environment", name, "--apply")
                self.assertEqual((status, api.requests), (2, []))


class RealTransport(unittest.TestCase):
    def test_follows_no_redirect(self):
        handler = reaper._NoRedirect()
        self.assertIsNone(handler.redirect_request(
            None, None, 302, "Found", {}, "https://example.invalid/"))
        self.assertIs(reaper.main.__defaults__[2], reaper.https_transport)


if __name__ == "__main__":
    unittest.main()
