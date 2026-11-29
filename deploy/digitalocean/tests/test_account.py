"""Offline tests of account.py, with a fake transport.

    python3 -B -m unittest discover -s deploy/digitalocean/tests

Sockets are disabled for the whole module: a test that reached for the network
would fail.
"""
import importlib.util
import io
import json
import pathlib
import socket
import unittest
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("account", HERE.parent / "account.py")
account = importlib.util.module_from_spec(spec)
spec.loader.exec_module(account)
reaper = account.reaper

TOKEN = "fake-token-for-offline-tests-77a0"
OURS = "11111111-2222-3333-4444-555555555555"
RUN = "0a1b2c3d"
_real_socket = socket.socket


def setUpModule():
    def refuse(*_args, **_kwargs):
        raise AssertionError("an account test tried to use the network")

    socket.socket = refuse


def tearDownModule():
    socket.socket = _real_socket


def vpc(vpc_id, region="nyc3", default=True):
    return {"id": vpc_id, "region": region, "default": default}


def reply(body, status=200):
    return reaper.Response(status, json.dumps(body).encode())


class FakeApi:
    """Gives the next prepared reply and records every request."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, method, url, headers):
        self.requests.append((method, url, dict(headers)))
        answer = self.replies.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class Case(unittest.TestCase):
    def ask(self, api, *argv, token=TOKEN):
        out = io.StringIO()
        environ = {} if token is None else {"DIGITALOCEAN_TOKEN": token}
        status = account.main(list(argv), environ=environ, transport=api, out=out)
        text = out.getvalue()
        if token:
            self.assertNotIn(token, text, "the token was printed")
        for method, url, _ in getattr(api, "requests", []):
            self.assertEqual(method, "GET", "the check changed something")
            self.assertEqual(urllib.parse.urlsplit(url).netloc, "api.digitalocean.com")
        return status, text


class Anchor(Case):
    def test_prints_the_default_vpc_of_the_region_and_nothing_else(self):
        api = FakeApi(reply({"vpcs": [vpc("a", "ams3"), vpc("b", default=False), vpc(OURS)]}))
        self.assertEqual(self.ask(api, "anchor", "nyc3"), (0, OURS + "\n"))

    def test_follows_every_page(self):
        api = FakeApi(
            reply({"vpcs": [vpc("a", "ams3")],
                   "links": {"pages": {"next": f"{account.VPCS}?page=2"}}}),
            reply({"vpcs": [vpc(OURS)]}))
        self.assertEqual(self.ask(api, "anchor", "nyc3"), (0, OURS + "\n"))
        self.assertEqual(len(api.requests), 2)

    def test_none_or_two_is_refused(self):
        for listed in ([], [vpc("a", "ams3")], [vpc("a", default=False)],
                       [vpc("a"), vpc("b")]):
            with self.subTest(listed):
                status, text = self.ask(FakeApi(reply({"vpcs": listed})), "anchor", "nyc3")
                self.assertEqual(status, 1)
                self.assertIn("not one", text)

    def test_failures(self):
        for answer in (reply({"message": TOKEN}, 401), reply({}), reply({"vpcs": None}),
                       reply({"vpcs": [{"id": "a"}]}), reply({"vpcs": [vpc("a b")]}),
                       reply({"vpcs": [vpc(OURS, default="yes")]}),
                       reaper.Response(200, b"<html>"), OSError(f"refused {TOKEN}")):
            with self.subTest(answer):
                status, text = self.ask(FakeApi(answer), "anchor", "nyc3")
                self.assertEqual(status, 1, text)
                self.assertIn("ERROR", text)


class SameAccount(Case):
    def test_yes_only_when_that_vpc_is_shown(self):
        api = FakeApi(reply({"vpc": vpc(OURS)}))
        self.assertEqual(self.ask(api, "same-account", OURS), (0, ""))
        self.assertEqual(api.requests[0][1], f"{account.VPCS}/{OURS}")

    def test_another_team_is_refused(self):
        status, text = self.ask(FakeApi(reply({"message": "not found"}, 404)),
                                "same-account", OURS)
        self.assertEqual(status, 1)
        self.assertIn("cannot see VPC", text)

    def test_anything_else_is_not_a_yes(self):
        for answer in (reply({}, 401), reply({}, 403), reply({}, 500), reply({}, 204),
                       reply({}, 302), reply({}), reply({"vpc": None}),
                       reply({"vpc": vpc("another")}), reaper.Response(200, b"<html>"),
                       OSError("no route")):
            with self.subTest(answer):
                status, text = self.ask(FakeApi(answer), "same-account", OURS)
                self.assertEqual(status, 1, text)
                self.assertIn("account:", text)


class NoneLeft(Case):
    TAG = f"stp-run:{RUN}"

    def droplets(self, *items):
        return reply({"droplets": [{"id": number, "name": f"d{number}", "tags": tags}
                                   for number, tags in items]})

    def test_nothing_listed(self):
        api = FakeApi(self.droplets())
        self.assertEqual(self.ask(api, "none-left", RUN), (0, ""))
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(api.requests[0][1]).query)
        self.assertEqual(query["tag_name"], [self.TAG])

    def test_droplets_of_other_runs_do_not_count(self):
        api = FakeApi(self.droplets((1, ["stp-run:ffffffff"]), (2, [])))
        self.assertEqual(self.ask(api, "none-left", RUN), (0, ""))

    def test_a_droplet_of_the_run_is_named(self):
        api = FakeApi(self.droplets((7, [self.TAG]), (3, ["x", self.TAG])))
        status, text = self.ask(api, "none-left", RUN)
        self.assertEqual(status, 1)
        self.assertIn("still listed: 3 7", text)

    def test_a_listing_that_fails_is_not_a_yes(self):
        for answer in (reply({}, 500), reply({}, 404), reply({}), OSError("no route")):
            with self.subTest(answer):
                status, text = self.ask(FakeApi(answer), "none-left", RUN)
                self.assertEqual(status, 1, text)


class Refusals(Case):
    def test_arguments(self):
        for argv in ([], ["anchor"], ["anchor", "moon"], ["anchor", "nyc3", "x"],
                     ["same-account", "../droplets"], ["same-account", "a/b"],
                     ["same-account", "a?x=1"], ["none-left", "ABCDEF12"],
                     ["none-left", "*"], ["delete", RUN], [TOKEN, RUN]):
            with self.subTest(argv):
                api = FakeApi()
                status, text = self.ask(api, *argv)
                self.assertEqual(status, 2, text)
                self.assertEqual(api.requests, [])

    def test_token(self):
        for token in (None, "", "two words", "line\nbreak"):
            with self.subTest(token=token):
                api = FakeApi()
                out = io.StringIO()
                environ = {} if token is None else {"DIGITALOCEAN_TOKEN": token}
                status = account.main(["none-left", RUN], environ=environ, transport=api,
                                      out=out)
                self.assertEqual(status, 2)
                self.assertEqual(api.requests, [])


if __name__ == "__main__":
    unittest.main()
