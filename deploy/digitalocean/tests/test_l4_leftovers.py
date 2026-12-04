"""Offline tests of leftovers.py, with a stand-in for the API."""
import io
import json
import pathlib
import sys
import unittest
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import leftovers  # noqa: E402
import reaper  # noqa: E402

TOKEN = "fake-token-for-offline-tests-51aa"
RUN = "0a1b2c3d"
ENVIRONMENT = "stp-vtest"
VPC = "0f0e0d0c-default-vpc"
ARGS = ["--environment", ENVIRONMENT, "--run", RUN, "--expires-at", "2026-12-01T10:20:30Z",
        "--account-vpc", VPC]
RUN_TAG = f"stp-run:{RUN}"
EXPIRY_TAG = "stp-expires:20261201T102030Z"
SHARED = f"stp-env:{ENVIRONMENT}"


def tag(name, count=0):
    return {"name": name, "resources": {"count": count}}


class Api:
    def __init__(self):
        self.droplets, self.vpcs, self.firewalls, self.ssh_keys = [], [], [], []
        self.tags = [tag(SHARED)]
        self.anchor = 200
        self.fail = ""
        self.delete_status = 204
        self.keep_deleted = False
        self.calls = []

    def __call__(self, method, url, headers):
        parts = urllib.parse.urlsplit(url)
        self.calls.append((method, parts.path))
        assert parts.netloc == "api.digitalocean.com"
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        if self.fail and parts.path.endswith(self.fail):
            return reaper.Response(500, b"{}")
        if method == "DELETE":
            assert parts.path.startswith("/v2/tags/")
            if self.delete_status == 204 and not self.keep_deleted:
                name = urllib.parse.unquote(parts.path.removeprefix("/v2/tags/"))
                self.tags = [t for t in self.tags if t["name"] != name]
            return reaper.Response(self.delete_status, b"")
        assert method == "GET"
        if parts.path == f"/v2/vpcs/{VPC}":
            return reaper.Response(self.anchor, json.dumps({"vpc": {"id": VPC}}).encode())
        member = {"/v2/droplets": "droplets", "/v2/vpcs": "vpcs", "/v2/firewalls": "firewalls",
                  "/v2/account/keys": "ssh_keys", "/v2/tags": "tags"}[parts.path]
        return reaper.Response(200, json.dumps({member: getattr(self, member)}).encode())

    def deleted(self):
        return [path for method, path in self.calls if method == "DELETE"]


class Leftovers(unittest.TestCase):
    def run_it(self, api, *args, environ=None):
        out = io.StringIO()
        status = leftovers.main(list(args or [*ARGS, "--apply"]),
                                {"DIGITALOCEAN_TOKEN": TOKEN} if environ is None else environ,
                                api, out)
        self.assertNotIn(TOKEN, out.getvalue())
        return status, out.getvalue()

    def test_nothing_left(self):
        status, out = self.run_it(Api())
        self.assertEqual(status, 0, out)
        self.assertIn("nothing of run", out)

    def test_removes_only_the_runs_unused_tags(self):
        api = Api()
        other = [tag("stp-run:ffffffff"), tag("stp-expires:20261201T102031Z")]
        api.tags += [tag(RUN_TAG), tag(EXPIRY_TAG), *other]
        status, out = self.run_it(api)
        self.assertEqual(status, 0, out)
        self.assertEqual(api.deleted(), [f"/v2/tags/{RUN_TAG}", f"/v2/tags/{EXPIRY_TAG}"])
        self.assertEqual(api.tags, [tag(SHARED), *other])

    def test_without_apply_nothing_is_deleted(self):
        api = Api()
        api.tags += [tag(RUN_TAG)]
        status, out = self.run_it(api, *ARGS)
        self.assertEqual(status, 1, out)
        self.assertEqual(api.deleted(), [])

    def test_a_tag_that_something_carries_is_not_deleted(self):
        api = Api()
        api.tags += [tag(RUN_TAG, 1)]
        status, out = self.run_it(api)
        self.assertEqual(status, 1, out)
        self.assertEqual(api.deleted(), [])
        api = Api()
        api.tags += [tag(EXPIRY_TAG, 3)]
        status, out = self.run_it(api)
        self.assertEqual(status, 0, out)
        self.assertIn("another run", out)
        self.assertEqual(api.deleted(), [])

    def test_a_tag_whose_use_is_not_known_is_not_deleted(self):
        for name in (RUN_TAG, EXPIRY_TAG):
            with self.subTest(name):
                api = Api()
                api.tags += [{"name": name, "resources": {}}]
                status, out = self.run_it(api)
                self.assertEqual(status, 1, out)
                self.assertIn("LEFT BEHIND", out)
                self.assertEqual(api.deleted(), [])
        # Another's tag listed without a count says nothing about this run.
        api = Api()
        api.tags += [{"name": "another", "resources": {}}]
        self.assertEqual(self.run_it(api)[0], 0)

    def test_every_kind_of_leftover_fails(self):
        own = f"{ENVIRONMENT}-{RUN}"
        for kind, item in (
                ("droplets", {"id": 7, "name": "x", "tags": [RUN_TAG]}),
                ("vpcs", {"name": f"{own}-bench"}),
                ("firewalls", {"name": f"{own}-low-drop"}),
                ("ssh_keys", {"name": own}),
                ("tags", tag(f"stp-node:{own}-bench"))):
            with self.subTest(kind):
                api = Api()
                getattr(api, kind).append(item)
                status, out = self.run_it(api)
                self.assertEqual(status, 1, out)
                self.assertIn("LEFT BEHIND", out)
                self.assertEqual(api.deleted(), [])

    def test_other_runs_are_left_alone(self):
        api = Api()
        for name in (f"{ENVIRONMENT}-ffffffff-bench", f"{ENVIRONMENT}-{RUN}9", f"x{ENVIRONMENT}-{RUN}"):
            api.vpcs.append({"name": name})
            api.tags.append(tag(f"stp-node:{name}"))
        api.droplets.append({"id": 8, "name": "x", "tags": ["stp-run:ffffffff"]})
        self.assertEqual(self.run_it(api)[0], 0)

    def test_another_accounts_token_reports_nothing_as_gone(self):
        for status_code in (404, 401, 500):
            api = Api()
            api.anchor = status_code
            api.tags += [tag(RUN_TAG)]
            status, out = self.run_it(api)
            self.assertEqual(status, 1, out)
            self.assertNotIn("nothing of run", out)
            self.assertEqual(len(api.calls), 1)

    def test_a_listing_that_fails_is_not_nothing(self):
        for path in ("/droplets", "/vpcs", "/firewalls", "/keys", "/tags"):
            with self.subTest(path):
                api = Api()
                api.fail = path
                status, out = self.run_it(api)
                self.assertEqual(status, 1, out)
                self.assertNotIn("nothing of run", out)

    def test_unreadable_items_are_not_nothing(self):
        for kind, item in (("vpcs", {"name": 1}), ("tags", {"name": "a"}), ("tags", {"name": "a", "resources": 1}),
                           ("ssh_keys", {})):
            with self.subTest(kind, item=item):
                api = Api()
                getattr(api, kind).append(item)
                status, out = self.run_it(api)
                self.assertEqual(status, 1, out)
                self.assertNotIn("nothing of run", out)

    def test_a_failed_or_ineffective_deletion_fails(self):
        for change in ({"delete_status": 403}, {"keep_deleted": True}):
            api = Api()
            api.tags += [tag(RUN_TAG)]
            vars(api).update(change)
            status, out = self.run_it(api)
            self.assertEqual(status, 1, out)

    def test_refusals(self):
        for index, bad in ((1, "A B"), (3, "../x"), (5, "tomorrow"), (7, "a/b")):
            args = list(ARGS)
            args[index] = bad
            api = Api()
            self.assertEqual(self.run_it(api, *args)[0], 2)
            self.assertEqual(api.calls, [])
        api = Api()
        self.assertEqual(self.run_it(api, *ARGS, environ={})[0], 2)
        self.assertEqual(api.calls, [])


if __name__ == "__main__":
    unittest.main()
