#!/usr/bin/env python3
"""Check that a teardown looks at the account a run was made in.

    account.py anchor REGION          print the id of the region's default VPC
    account.py same-account VPC_ID    succeed only if the token can see that VPC
    account.py none-left RUN_ID       succeed only if no droplet of the run is listed

To a token of another team every resource of a run looks absent, so a destroy
removes nothing and still reports success. The region's default VPC, made by
hand and never removed by a run, is visible to its own team only: up.sh notes
its id before creating anything, and a destroy starts only if the token still
sees it.

Reads the token from DIGITALOCEAN_TOKEN and from nowhere else. Changes nothing.

Exit status: 0 yes, 1 no or it could not be established, 2 refused to start.
"""
import json
import os
import pathlib
import re
import sys
import urllib.parse

# Run with python3 -I, which leaves the script's own directory off the path.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import reaper  # noqa: E402

VPCS = f"https://{reaper.API_HOST}/v2/vpcs"
ARGUMENT = {
    "anchor": re.compile(r"[a-z]{3}[0-9]"),
    "same-account": re.compile(r"[A-Za-z0-9-]{1,64}"),
    "none-left": re.compile(r"[0-9a-f]{8}"),
}


def _vpc(item):
    vpc_id, region, default = item["id"], item["region"], item["default"]
    if (not isinstance(vpc_id, str) or not ARGUMENT["same-account"].fullmatch(vpc_id)
            or not isinstance(region, str) or type(default) is not bool):
        raise TypeError("not a VPC")
    return vpc_id, region, default


def anchor(api, region, say):
    query = urllib.parse.urlencode({"per_page": reaper.PAGE_SIZE})
    found = {vpc_id for vpc_id, where, default in api.pages(f"{VPCS}?{query}", "vpc", _vpc)
             if default and where == region}
    if len(found) != 1:
        say(f"account: region {region} shows {len(found)} default VPCs to this token, not one; "
            "see deploy/digitalocean/README.md, setup")
        return 1
    say(found.pop())
    return 0


def same_account(api, vpc_id, say):
    reply = api.call("GET", f"{VPCS}/{vpc_id}")
    if reply.status == 200:
        try:
            if json.loads(reply.body)["vpc"]["id"] == vpc_id:
                return 0
        except (ValueError, KeyError, TypeError):
            pass
        say("account: unexpected reply; cannot tell whose token this is")
    elif reply.status == 404:
        say(f"account: this token cannot see VPC {vpc_id}, which marks the account the run was "
            "made in. Use a token of that team. If the VPC itself was deleted, check in the "
            "control panel that nothing of the run is left")
    else:
        say(f"account: cannot tell whose token this is: HTTP {reply.status}")
    return 1


def none_left(api, run_id, say):
    tag = f"stp-run:{run_id}"
    left = sorted(d.id for d in api.droplets(tag) if tag in d.tags)
    if left:
        say(f"account: droplets of run {run_id} are still listed: "
            f"{' '.join(map(str, left))}. Run down.sh again; if they stay, delete them "
            "in the control panel")
        return 1
    return 0


def main(argv=None, environ=None, transport=reaper.https_transport, out=None):
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    token = environ.get("DIGITALOCEAN_TOKEN", "")

    def say(text):
        print(reaper.clean(text, token, limit=500), file=out)

    if len(argv) != 2 or argv[0] not in ARGUMENT or not ARGUMENT[argv[0]].fullmatch(argv[1]):
        say("account: refusing: usage: account.py anchor REGION | same-account VPC_ID | "
            "none-left RUN_ID")
        return 2
    if not token or not all(33 <= ord(c) < 127 for c in token):
        say("account: refusing: DIGITALOCEAN_TOKEN is not set to a usable value")
        return 2
    action = {"anchor": anchor, "same-account": same_account, "none-left": none_left}[argv[0]]
    try:
        return action(reaper.Api(transport, token), argv[1], say)
    except reaper.ReaperError as exc:
        say(f"account: ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
