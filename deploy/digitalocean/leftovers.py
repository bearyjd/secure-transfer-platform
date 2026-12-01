#!/usr/bin/env python3
"""After a run was destroyed, check that nothing of it is listed.

    leftovers.py --environment NAME --run ID --expires-at TIME --account-vpc ID
                 [--apply]

Lists droplets, VPCs, firewalls, SSH keys and tags, and reports every one that
belongs to the run. With --apply it deletes two things that no destroy removes,
and only while nothing carries them: the tag stp-run:ID and the run's
stp-expires tag. It deletes nothing else.

The environment's tag stp-env:NAME is shared by every run and stays, and so does
the region's default VPC, which a person made. Volumes, snapshots, reserved
addresses and other resources a run never creates are not looked at.

--account-vpc is the id noted when the run was made. A token that cannot see it
is another team's, to which everything looks absent: nothing is reported as gone
then.

Reads the token from DIGITALOCEAN_TOKEN and from nowhere else.

Exit status: 0 nothing of the run is listed, 1 something is, or it could not be
established, 2 refused to start.
"""
import argparse
import json
import os
import pathlib
import re
import sys
import urllib.parse

# Run with python3 -I, which leaves the script's own directory off the path.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import account  # noqa: E402
import reaper  # noqa: E402

API = f"https://{reaper.API_HOST}/v2"
EXPIRES = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
# What is listed, by the name of its member in the reply, and where.
NAMED = (("vpc", "vpcs"), ("firewall", "firewalls"), ("ssh_key", "account/keys"))


def _named(item):
    name = item["name"]
    if not isinstance(name, str):
        raise TypeError("a name is not text")
    return name


def _tag(item):
    # A missing count is kept as None: it does not show that nothing carries
    # the tag.
    name, count = item["name"], item["resources"].get("count")
    if not isinstance(name, str) or not (count is None or type(count) is int and count >= 0):
        raise TypeError("not a tag")
    return name, count


def of_run(name, environment, run_id):
    own = f"{environment}-{run_id}"
    return name == own or name.startswith(f"{own}-")


def listing(api, path, what, parse):
    query = urllib.parse.urlencode({"per_page": reaper.PAGE_SIZE})
    return api.pages(f"{API}/{path}?{query}", what, parse)


def sweep(api, environment, run_id, expires_at, apply, say):
    run_tag = f"stp-run:{run_id}"
    expiry_tag = "stp-expires:" + expires_at.replace("-", "").replace(":", "")
    left = []
    for droplet in api.droplets(run_tag):
        if run_tag in droplet.tags:
            left.append(f"droplet {droplet.id}")
    for what, path in NAMED:
        left += [f"{what} {name}" for name in listing(api, path, what, _named)
                 if of_run(name, environment, run_id)]
    removed = []
    for name, count in listing(api, "tags", "tag", _tag):
        node = name.startswith("stp-node:") and of_run(name.partition(":")[2], environment, run_id)
        if node:
            left.append(f"tag {name}")
        elif name in (run_tag, expiry_tag):
            if count is None:
                left.append(f"tag {name}: the listing does not say what carries it")
            elif count:
                # The expiry tag may be another run's too; the run tag may not.
                if name == run_tag:
                    left.append(f"tag {name}, on {count} resources")
                else:
                    say(f"leftovers: tag {name} is on {count} resources of another run; it stays")
            elif not apply:
                left.append(f"tag {name}")
            else:
                reply = api.call("DELETE", f"{API}/tags/{urllib.parse.quote(name, safe=':')}")
                if reply.status in (204, 404):
                    removed.append(name)
                else:
                    left.append(f"tag {name}: delete failed with HTTP {reply.status}")
    if removed:
        still = {name for name, _ in listing(api, "tags", "tag", _tag)}
        left += [f"tag {name}, still listed after its deletion" for name in removed if name in still]
        say(f"leftovers: removed the unused tags {' '.join(removed)}")
    if left:
        for item in left:
            say(f"leftovers: LEFT BEHIND: {item}")
        return 1
    say(f"leftovers: nothing of run {run_id} is listed; the tag stp-env:{environment} and the "
        "region's default VPC stay")
    return 0


def main(argv=None, environ=None, transport=reaper.https_transport, out=None):
    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    token = environ.get("DIGITALOCEAN_TOKEN", "")

    def say(text):
        print(reaper.clean(text, token, limit=500), file=out)

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    for name in ("--environment", "--run", "--expires-at", "--account-vpc"):
        parser.add_argument(name, required=True)
    parser.add_argument("--apply", action="store_true", help="delete the run's unused tags")
    args = parser.parse_args(argv)
    for value, pattern in ((args.environment, reaper.ENVIRONMENT), (args.run, account.ARGUMENT["none-left"]),
                           (args.expires_at, EXPIRES),
                           (args.account_vpc, account.ARGUMENT["same-account"])):
        if not pattern.fullmatch(value):
            say("leftovers: refusing: an argument is not in its form")
            return 2
    if not token or not all(33 <= ord(c) < 127 for c in token):
        say("leftovers: refusing: DIGITALOCEAN_TOKEN is not set to a usable value")
        return 2
    api = reaper.Api(transport, token)
    try:
        if account.same_account(api, args.account_vpc, say) != 0:
            return 1
        return sweep(api, args.environment, args.run, args.expires_at, args.apply, say)
    except (reaper.ReaperError, AttributeError) as exc:
        say(f"leftovers: ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
