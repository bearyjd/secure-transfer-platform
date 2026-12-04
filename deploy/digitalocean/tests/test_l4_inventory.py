"""Offline tests of inventory.py: the account as it is before a run and after it.

The API is a stand-in. Every request it sees must be a GET to the API host: the
inventory only reads.
"""
import io
import json
import pathlib
import stat
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import inventory  # noqa: E402
import reaper  # noqa: E402

TOKEN = "fake-token-for-offline-tests-6b1e"
RUN = "0a1b2c3d"
OTHER_RUN = "ffffffff"
ENVIRONMENT = "stp-vtest"
VPC = "0f0e0d0c-default-vpc"
EXPIRES = "2026-12-01T10:20:30Z"
RUN_TAG = f"stp-run:{RUN}"
EXPIRY_TAG = "stp-expires:20261201T102030Z"
SHARED = f"stp-env:{ENVIRONMENT}"


class Api:
    """The account: lists of what exists, as the API's listings show them."""

    def __init__(self):
        self.droplets = []
        self.vpcs = [{"id": VPC, "name": "default-nyc3", "region": "nyc3", "default": True}]
        self.firewalls = []
        self.ssh_keys = [{"id": 11, "name": "owner laptop"}]
        self.tags = [{"name": "owner-tag", "resources": {"count": 0}}]
        self.fail = ""
        # Member -> the meta.total its reply carries. DigitalOcean's replies always
        # carry one; by default this stand-in sends the true count.
        self.totals = {}
        self.requests = []

    def __call__(self, method, url, headers):
        parts = urllib.parse.urlsplit(url)
        self.requests.append((method, parts.netloc, parts.path))
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        if self.fail and parts.path.endswith(self.fail):
            return reaper.Response(500, json.dumps({"message": TOKEN}).encode())
        member = {"/v2/droplets": "droplets", "/v2/vpcs": "vpcs", "/v2/firewalls": "firewalls",
                  "/v2/account/keys": "ssh_keys", "/v2/tags": "tags"}[parts.path]
        items = getattr(self, member)
        body = {member: items, "meta": {"total": self.totals.get(member, len(items))}}
        return reaper.Response(200, json.dumps(body).encode())

    def add(self, kind, item):
        getattr(self, kind).append(item)
        return item

    def remove(self, kind, key):
        setattr(self, kind, [i for i in getattr(self, kind) if i.get("id", i.get("name")) != key])


def droplet(number, name, *tags):
    return {"id": number, "name": name, "tags": list(tags)}


class Case(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-inventory-")
        self.addCleanup(scratch.cleanup)
        self.dir = pathlib.Path(scratch.name)
        self.before = self.dir / "run.before.json"
        self.after = self.dir / "run.after.json"
        self.api = Api()

    def ask(self, *args, api=None, token=TOKEN):
        out = io.StringIO()
        api = api or self.api
        environ = {} if token is None else {"DIGITALOCEAN_TOKEN": token}
        status = inventory.main(list(args), environ, api, out)
        text = out.getvalue()
        self.assertNotIn(TOKEN, text, "the token was printed")
        for method, host, _ in api.requests:
            self.assertEqual((method, host), ("GET", "api.digitalocean.com"))
        return status, text

    def take_before(self, *extra, **changes):
        args = ["before", "--environment", ENVIRONMENT, "--run", RUN, "--expires-at", EXPIRES,
                "--region", "nyc3", "--expected-default-vpc", VPC, "--out", str(self.before),
                *extra]
        return self.ask(*args, **changes)

    def take_after(self, *extra):
        return self.ask("after", "--before", str(self.before), "--out", str(self.after), *extra)


class Listing(Case):
    def test_lists_ids_and_names_of_everything_and_changes_nothing(self):
        self.api.add("droplets", droplet(7, "other", "x"))
        self.api.add("firewalls", {"id": "fw-1", "name": "other-fw"})
        status, text = self.ask("list")
        self.assertEqual(status, 0, text)
        for expected in ("droplet 7 other", f"vpc {VPC} default-nyc3", "firewall fw-1 other-fw",
                         "ssh_key 11 owner laptop", "tag owner-tag"):
            self.assertIn(expected, text)
        self.assertEqual({path for _, _, path in self.api.requests},
                         {"/v2/droplets", "/v2/vpcs", "/v2/firewalls", "/v2/account/keys",
                          "/v2/tags"})


class Truncated(Case):
    """A listing that holds fewer items than its own meta.total is not a listing."""

    def test_a_short_listing_is_never_accepted_as_complete(self):
        for member, add in (("droplets", droplet(7, "other")),
                            ("vpcs", None), ("firewalls", {"id": "fw-1", "name": "fw"}),
                            ("ssh_keys", None), ("tags", None)):
            with self.subTest(member):
                self.setUp()
                if add:
                    self.api.add(member, add)
                self.api.totals[member] = len(getattr(self.api, member)) + 4
                status, text = self.take_before("--expected-droplets", "5")
                self.assertEqual(status, 1, text)
                self.assertIn("listing", text)
                self.assertFalse(self.before.exists(), "a record was written from a short listing")

    def test_the_example_of_the_review_an_empty_droplets_reply_with_total_five(self):
        self.api.totals["droplets"] = 5
        status, text = self.take_before()
        self.assertEqual(status, 1, text)
        self.assertNotIn("before the run: 0 droplets", text)
        self.assertFalse(self.before.exists())

    def test_a_short_listing_after_the_run_is_an_error_not_a_pass(self):
        self.assertEqual(self.take_before()[0], 0)
        self.api.totals["firewalls"] = 3
        status, text = self.take_after("--tolerate-run-tags")
        self.assertEqual(status, 1, text)
        self.assertIn("listing", text)
        self.assertNotIn("as it was", text)

    def test_a_listing_that_matches_its_total_passes_and_so_does_one_without_a_total(self):
        self.api.add("droplets", droplet(7, "other"))
        self.assertEqual(self.take_before("--expected-droplets", "1")[0], 0)
        self.api.totals["droplets"] = 1
        self.assertEqual(self.take_after()[0], 0)

    def test_a_total_that_is_not_a_whole_number_is_an_error(self):
        for bad in ("5", True, -1, 1.5, None):
            with self.subTest(bad):
                self.api.totals["tags"] = bad
                self.assertEqual(self.take_before()[0], 1)


class Before(Case):
    def test_a_clean_dedicated_account_is_recorded(self):
        status, text = self.take_before()
        self.assertEqual(status, 0, text)
        self.assertEqual(stat.S_IMODE(self.before.stat().st_mode), 0o600)
        data = json.loads(self.before.read_text())
        self.assertEqual((data["environment"], data["run_id"], data["expires_at"], data["region"]),
                         (ENVIRONMENT, RUN, EXPIRES, "nyc3"))
        self.assertEqual(data["expected_default_vpc"], VPC)
        self.assertEqual(data["vpcs"], [{"id": VPC, "name": "default-nyc3", "region": "nyc3",
                                         "default": True}])
        self.assertEqual(data["ssh_keys"], [{"id": "11", "name": "owner laptop"}])
        self.assertEqual(data["tags"], ["owner-tag"])
        self.assertEqual(data["droplets"], [])

    def test_the_shared_environment_tag_alone_is_fine(self):
        self.api.add("tags", {"name": SHARED, "resources": {"count": 0}})
        self.assertEqual(self.take_before()[0], 0)

    def test_another_default_vpc_is_refused_and_nothing_is_written(self):
        for vpcs, why in (
                ([], "no default VPC"),
                ([{"id": "other-vpc", "name": "d", "region": "nyc3", "default": True}],
                 "other-vpc"),
                ([{"id": VPC, "name": "d", "region": "nyc3", "default": True},
                  {"id": "second", "name": "d2", "region": "nyc3", "default": True}], "second"),
                ([{"id": VPC, "name": "d", "region": "nyc3", "default": False}],
                 "no default VPC"),
                ([{"id": VPC, "name": "d", "region": "ams3", "default": True}],
                 "no default VPC")):
            with self.subTest(vpcs):
                self.api.vpcs = vpcs
                status, text = self.take_before()
                self.assertEqual(status, 1, text)
                self.assertIn("REFUSED", text)
                self.assertIn(why, text)
                self.assertFalse(self.before.exists())

    def test_more_droplets_than_expected_are_refused(self):
        self.api.add("droplets", droplet(7, "somebody-elses"))
        status, text = self.take_before()
        self.assertEqual(status, 1, text)
        self.assertIn("1 droplet", text)
        self.assertIn("expected 0", text)
        self.assertIn("7", text)
        self.assertFalse(self.before.exists())
        self.assertEqual(self.take_before("--expected-droplets", "1")[0], 0)
        self.api.add("droplets", droplet(8, "second"))
        self.assertEqual(self.take_before("--expected-droplets", "1")[0], 1)

    def test_what_another_run_of_this_environment_made_is_refused(self):
        other = f"{ENVIRONMENT}-{OTHER_RUN}"
        for kind, item in (
                ("droplets", droplet(9, other, "stp-env:stp-vtest")),
                ("vpcs", {"id": "v2", "name": other, "region": "nyc3", "default": False}),
                ("firewalls", {"id": "f2", "name": f"{other}-bench"}),
                ("ssh_keys", {"id": 12, "name": other}),
                ("tags", {"name": f"stp-run:{OTHER_RUN}", "resources": {"count": 0}}),
                ("tags", {"name": "stp-expires:20261201T000000Z", "resources": {"count": 0}}),
                ("tags", {"name": f"stp-node:{other}-bench", "resources": {"count": 0}})):
            with self.subTest(kind, item=item):
                api = Api()
                api.add(kind, item)
                status, text = self.take_before("--expected-droplets", "5", api=api)
                self.assertEqual(status, 1, text)
                self.assertIn("another run", text)
                self.assertFalse(self.before.exists())

    def test_a_droplet_of_the_environment_is_refused_even_if_droplets_were_expected(self):
        self.api.add("droplets", droplet(9, "innocent-name", SHARED))
        status, text = self.take_before("--expected-droplets", "5")
        self.assertEqual(status, 1, text)
        self.assertIn("another run", text)

    def test_names_of_other_environments_are_not_this_runs_business(self):
        self.api.add("vpcs", {"id": "v3", "name": f"stp-other-{OTHER_RUN}", "region": "nyc3",
                              "default": False})
        self.assertEqual(self.take_before()[0], 0)

    def test_a_listing_that_fails_is_a_refusal(self):
        for path in ("droplets", "vpcs", "firewalls", "keys", "tags"):
            with self.subTest(path):
                self.api.fail = path
                status, text = self.take_before()
                self.assertEqual(status, 1, text)
                self.assertFalse(self.before.exists())


class After(Case):
    def start(self):
        self.assertEqual(self.take_before()[0], 0)

    def test_an_account_as_it_was_passes(self):
        self.start()
        status, text = self.take_after()
        self.assertEqual(status, 0, text)
        self.assertEqual(json.loads(self.after.read_text())["vpcs"],
                         json.loads(self.before.read_text())["vpcs"])

    def test_the_shared_tag_may_have_been_added(self):
        self.start()
        self.api.add("tags", {"name": SHARED, "resources": {"count": 0}})
        self.assertEqual(self.take_after()[0], 0)

    def test_the_runs_unused_tags_are_tolerated_only_when_asked(self):
        self.start()
        self.api.add("tags", {"name": SHARED, "resources": {"count": 0}})
        self.api.add("tags", {"name": RUN_TAG, "resources": {"count": 0}})
        self.api.add("tags", {"name": EXPIRY_TAG, "resources": {"count": 0}})
        status, text = self.take_after()
        self.assertEqual(status, 1, text)
        self.assertIn(RUN_TAG, text)
        self.assertEqual(self.take_after("--tolerate-run-tags")[0], 0)

    def test_what_the_run_left_is_reported_loudly_with_the_command_to_list(self):
        self.start()
        other = f"{ENVIRONMENT}-{RUN}"
        self.api.add("droplets", droplet(21, f"{other}-bench", RUN_TAG))
        self.api.add("vpcs", {"id": "v9", "name": other, "region": "nyc3", "default": False})
        self.api.add("firewalls", {"id": "f9", "name": f"{other}-bench"})
        self.api.add("ssh_keys", {"id": 31, "name": other})
        status, text = self.take_after("--tolerate-run-tags")
        self.assertEqual(status, 1, text)
        self.assertIn("ACCOUNT CHANGED", text)
        for expected in ("droplet 21", "vpc v9", "firewall f9", "ssh_key 31"):
            self.assertIn(expected, text)
        self.assertIn("of this run", text)
        self.assertIn("inventory.py list --environment stp-vtest", text)
        self.assertIn("Nothing was changed", text)
        # The comparison can be made again: the exact command is printed.
        self.assertIn(f"python3 -I deploy/digitalocean/inventory.py after --before {self.before} "
                      f"--out {self.after} --tolerate-run-tags\n", text)
        self.assertNotIn("the same command once more", text)
        status, text = self.take_after()
        self.assertIn(f"--before {self.before} --out {self.after}\n", text)
        self.assertNotIn("--tolerate-run-tags", text.split("python3 -I", 1)[-1])

    def test_what_is_gone_that_was_not_the_runs_is_reported(self):
        self.api.add("droplets", droplet(7, "somebody-elses"))
        self.assertEqual(self.take_before("--expected-droplets", "1")[0], 0)
        self.api.droplets = []
        self.api.remove("ssh_keys", 11)
        status, text = self.take_after("--tolerate-run-tags")
        self.assertEqual(status, 1, text)
        self.assertIn("MISSING droplet 7 somebody-elses", text)
        self.assertIn("MISSING ssh_key 11 owner laptop", text)

    def test_what_appeared_that_is_not_the_runs_is_reported_too(self):
        self.start()
        self.api.add("firewalls", {"id": "f1", "name": "someone-added-this"})
        status, text = self.take_after("--tolerate-run-tags")
        self.assertEqual(status, 1, text)
        self.assertIn("ADDED firewall f1 someone-added-this", text)
        self.assertNotIn("of this run", text)

    def test_a_renamed_resource_is_a_difference(self):
        self.start()
        self.api.ssh_keys[0]["name"] = "renamed"
        status, text = self.take_after("--tolerate-run-tags")
        self.assertEqual(status, 1, text)
        self.assertIn("MISSING ssh_key 11 owner laptop", text)
        self.assertIn("ADDED ssh_key 11 renamed", text)

    def test_names_from_the_api_are_printed_safely(self):
        self.start()
        self.api.add("firewalls", {"id": "f1", "name": "evil\x1b[2J\nname"})
        _, text = self.take_after()
        self.assertNotIn("\x1b", text)

    def test_it_cannot_compare_without_a_good_record_or_listing(self):
        status, text = self.take_after()
        self.assertEqual(status, 1, text)
        self.start()
        self.before.write_text("{not json")
        self.assertEqual(self.take_after()[0], 1)
        self.before.write_text("{}")
        self.assertEqual(self.take_after()[0], 1)
        self.start()
        self.api.fail = "tags"
        self.assertEqual(self.take_after()[0], 1)


class Arguments(Case):
    def test_refusals(self):
        good = ["before", "--environment", ENVIRONMENT, "--run", RUN, "--expires-at", EXPIRES,
                "--region", "nyc3", "--expected-default-vpc", VPC, "--out", str(self.before)]
        for args in ([], ["nothing"], ["list", "--environment", "Bad Name"],
                     good[:-2], [*good[:4], "NOTHEX!!", *good[5:]],
                     [*good[:6], "yesterday", *good[7:]],
                     [*good[:8], "moon", *good[9:]],
                     [*good[:10], "a b", *good[11:]],
                     [*good, "--expected-droplets", "-1"], [*good, "--expected-droplets", "x"]):
            with self.subTest(args):
                status, text = self.ask(*args)
                self.assertEqual(status, 2, text)
        self.assertEqual(self.api.requests, [])
        self.assertFalse(self.before.exists())

    def test_without_a_usable_token_nothing_is_asked(self):
        for token in (None, "", "two words"):
            with self.subTest(token):
                status, text = self.ask("list", token=token)
                self.assertEqual(status, 2, text)
        self.assertEqual(self.api.requests, [])

    def test_the_program_reads_no_other_source_of_a_token(self):
        text = pathlib.Path(inventory.__file__).read_text()
        self.assertNotIn("~/.config", text)
        self.assertNotIn("expanduser", text)
        self.assertIn("os.environ", text)


if __name__ == "__main__":
    unittest.main()
