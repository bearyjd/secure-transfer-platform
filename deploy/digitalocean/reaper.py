#!/usr/bin/env python3
"""Delete the droplets of one test environment whose expiry has passed.

    reaper.py [--environment NAME]           list, delete nothing (dry run)
    reaper.py [--environment NAME] --apply   delete the expired ones

Reads the token from DIGITALOCEAN_TOKEN and from nowhere else.

A droplet is deleted only if it carries the tag stp-env:NAME and exactly one
well-formed expiry tag, stp-expires:YYYYMMDDTHHMMSSZ, naming a time in the
past. A droplet of the environment whose expiry is missing, malformed or
doubled is reported and left alone, and the exit status says so. If the
droplets cannot all be listed, nothing is deleted.

Only droplets are removed. VPCs, firewalls, tags, SSH keys, volumes,
snapshots, reserved addresses and local OpenTofu state are not touched.

Exit status: 0 done, 1 something needs a person, 2 refused to start.
"""
import argparse
import dataclasses
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_HOST = "api.digitalocean.com"
DROPLETS = f"https://{API_HOST}/v2/droplets"
PAGE_SIZE = 200
MAX_PAGES = 100
ENVIRONMENT = re.compile(r"[a-z][a-z0-9-]{1,22}[a-z0-9]")
EXPIRY_PREFIX = "stp-expires"
EXPIRY = re.compile(r"stp-expires:([0-9]{8}T[0-9]{6}Z)")
# A token that starts like this is one the offline tests made up (lib.sh has the
# same prefix). Any other token is real.
TEST_TOKEN_PREFIX = "fake-token-for-offline-tests-"
NOT_CLEANED = ("reaper: removes droplets only; VPCs, firewalls, tags, SSH keys and "
               "local state stay behind")


class ReaperError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class Response:
    status: int
    body: bytes


@dataclasses.dataclass(frozen=True)
class Droplet:
    id: int
    name: str
    tags: tuple


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the token wherever it points. Never follow one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def https_transport(method, url, headers):
    """The real transport: transport(method, url, headers) -> Response."""
    request = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=30) as reply:
            return Response(reply.status, reply.read())
    except urllib.error.HTTPError as exc:   # includes refused redirects
        return Response(exc.code, exc.read())


def clean(text, token, limit=200):
    """Text from outside, made safe to print: no token, no control characters."""
    text = str(text)
    if token:
        text = text.replace(token, "[token]")
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in text)[:limit]


class Api:
    def __init__(self, transport, token):
        self._transport = transport
        self._token = token

    def call(self, method, url):
        parts = urllib.parse.urlsplit(url)
        if (parts.scheme, parts.netloc) not in (("https", API_HOST), ("https", f"{API_HOST}:443")):
            raise ReaperError(f"refusing to send the token to {clean(url, self._token)}")
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json",
                   "User-Agent": "stp-vtest-reaper"}
        try:
            return self._transport(method, url, headers)
        except Exception as exc:   # whatever failed, do not print it unfiltered
            raise ReaperError(f"{method} failed: {type(exc).__name__}: "
                              f"{clean(exc, self._token)}") from None

    def pages(self, url, what, parse):
        """Every item of a listing of `what`s, following every page.

        A reply that carries meta.total says how many items the whole listing
        has. A listing that ends with fewer (or more) different items than that
        is cut short or inconsistent, and is an error, never a smaller listing.

        With a real token every page must carry meta.total: a reply without one
        cannot be checked, and is refused. Only under the token of the offline
        tests may a stand-in leave it out.
        """
        real = not self._token.startswith(TEST_TOKEN_PREFIX)
        found, visited, totals = {}, set(), set()
        while url:
            if url in visited or len(visited) >= MAX_PAGES:
                raise ReaperError(f"the {what} listing does not end")
            visited.add(url)
            reply = self.call("GET", url)
            if reply.status != 200:
                raise ReaperError(f"listing {what}s failed: HTTP {reply.status} "
                                  f"{clean(_message(reply.body), self._token)}")
            try:
                page = json.loads(reply.body)
                for item in [parse(item) for item in page[f"{what}s"]]:
                    found.setdefault(repr(item), item)
                meta = page.get("meta")
                if isinstance(meta, dict) and "total" in meta:
                    total = meta["total"]
                    if type(total) is not int or total < 0:
                        raise TypeError("total is not a count")
                    totals.add(total)
                elif real:
                    raise ReaperError(f"the {what} listing cannot be checked: a reply "
                                      "carries no meta.total")
                links = page.get("links") or {}
                url = (links.get("pages") or {}).get("next")
                if url is not None and not isinstance(url, str):
                    raise TypeError("next page is not text")
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ReaperError(f"listing {what}s failed: unexpected reply "
                                  f"({type(exc).__name__})") from None
        if len(totals) > 1:
            raise ReaperError(f"the {what} listing is not consistent: its pages give "
                              "different totals")
        if totals and totals != {len(found)}:
            raise ReaperError(f"the {what} listing is not complete: {len(found)} found, "
                              f"the reply says {next(iter(totals))}")
        return list(found.values())

    def droplets(self, tag):
        """Every droplet the API returns for a tag, following every page."""
        query = urllib.parse.urlencode({"tag_name": tag, "per_page": PAGE_SIZE})
        listed = self.pages(f"{DROPLETS}?{query}", "droplet", _droplet)
        return list({droplet.id: droplet for droplet in listed}.values())

    def delete(self, droplet_id):
        return self.call("DELETE", f"{DROPLETS}/{droplet_id}")


def _message(body):
    try:
        return json.loads(body)["message"]
    except (ValueError, KeyError, TypeError):
        return ""


def _droplet(item):
    droplet_id, name, tags = item["id"], item["name"], item["tags"]
    if (type(droplet_id) is not int or droplet_id <= 0 or not isinstance(name, str)
            or not isinstance(tags, list) or not all(isinstance(t, str) for t in tags)):
        raise TypeError("not a droplet")
    return Droplet(droplet_id, name, tuple(tags))


def expiry_of(tags):
    """(expiry as seconds since the epoch, None) or (None, what is wrong)."""
    # Anything that looks like an expiry tag counts, so a second, odd one is
    # not silently ignored.
    candidates = [t for t in tags if t.lower().startswith(EXPIRY_PREFIX)]
    if not candidates:
        return None, "no expiry tag"
    if len(candidates) > 1:
        return None, "more than one expiry tag"
    match = EXPIRY.fullmatch(candidates[0])
    if not match:
        return None, "malformed expiry tag"
    try:
        moment = datetime.datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ")
    except ValueError:
        return None, "expiry tag is not a real time"
    return moment.replace(tzinfo=datetime.timezone.utc).timestamp(), None


def reap(environment, apply, token, transport, clock, out):
    api = Api(transport, token)
    tag = f"stp-env:{environment}"
    mode = "delete" if apply else "dry run"

    def say(text):
        print(clean(text, token, limit=500), file=out)

    say(f"reaper: environment {environment}, mode: {mode}")
    try:
        listed = api.droplets(tag)
    except ReaperError as exc:
        say(f"reaper: ERROR: {exc}; nothing deleted")
        return 1
    now = clock()
    counts = dict.fromkeys(("expired", "deleted", "active", "invalid", "errors", "ignored"), 0)
    for droplet in sorted(listed, key=lambda d: d.id):
        # The server was asked to filter by tag. Check again regardless.
        if tag not in droplet.tags:
            counts["ignored"] += 1
            continue
        who = f"id={droplet.id} name={clean(droplet.name, token, limit=64)}"
        expiry, problem = expiry_of(droplet.tags)
        if problem:
            counts["invalid"] += 1
            say(f"INVALID  {who}: {problem}; not deleted, look at it by hand")
        elif not expiry < now:
            counts["active"] += 1
            say(f"active   {who}: expires in {int(expiry - now)} s")
        else:
            counts["expired"] += 1
            ago = int(now - expiry)
            if not apply:
                say(f"expired  {who}: {ago} s ago; would delete (dry run)")
                continue
            try:
                reply = api.delete(droplet.id)
            except ReaperError as exc:
                counts["errors"] += 1
                say(f"ERROR    {who}: {exc}")
                continue
            if reply.status == 204:
                counts["deleted"] += 1
                say(f"expired  {who}: {ago} s ago; deleted")
            elif reply.status == 404:
                say(f"expired  {who}: already gone")
            else:
                counts["errors"] += 1
                say(f"ERROR    {who}: delete failed: HTTP {reply.status} "
                    f"{clean(_message(reply.body), token)}")
    say("reaper: " + " ".join(f"{k}={v}" for k, v in counts.items()))
    say(NOT_CLEANED)
    return 1 if counts["invalid"] or counts["errors"] else 0


def main(argv=None, environ=None, transport=https_transport, clock=time.time,
         out=None):
    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     allow_abbrev=False)
    parser.add_argument("--environment", default="stp-vtest")
    parser.add_argument("--apply", action="store_true",
                        help="delete; without this nothing is deleted")
    args = parser.parse_args(argv)
    if not ENVIRONMENT.fullmatch(args.environment):
        print("reaper: refusing: not a valid environment name", file=out)
        return 2
    token = environ.get("DIGITALOCEAN_TOKEN", "")
    if not token or not all(33 <= ord(c) < 127 for c in token):
        print("reaper: refusing: DIGITALOCEAN_TOKEN is not set to a usable value", file=out)
        return 2
    return reap(args.environment, args.apply, token, transport, clock, out)


if __name__ == "__main__":
    sys.exit(main())
