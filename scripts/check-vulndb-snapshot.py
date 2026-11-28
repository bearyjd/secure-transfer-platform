"""Check that the vulnerability database snapshot is well formed and fresh.

    python3 -I scripts/check-vulndb-snapshot.py SNAPSHOT MAX_AGE_DAYS [NOW_UNIX]

SNAPSHOT is the key=value file deploy/dev/fetch-vulndb.py writes. Fails
unless it has, exactly once each:

- fetched_at_unix: a decimal integer no earlier than 2020-01-01 and no
  later than now, at most MAX_AGE_DAYS before now;
- db_modified: a UTC time in the form 2026-11-28T09:00:00Z, no later than
  fetched_at_unix;
- zip_sha256: 64 lowercase hex digits.

NOW_UNIX, for tests, replaces the current time. On success, prints the
snapshot's identity for the gate log.
"""

import calendar
import re
import sys
import time

REQUIRED = ("fetched_at_unix", "db_modified", "zip_sha256")
EARLIEST = 1577836800  # 2020-01-01T00:00:00Z
MAX_SIZE = 1 << 12


def fail(msg):
    sys.exit("vulndb snapshot: " + msg + "; run make dev-image-refresh")


def parse(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_SIZE + 1)
    except OSError as e:
        fail(f"cannot read {path}: {e}")
    if len(raw) > MAX_SIZE:
        fail(f"{path} is larger than {MAX_SIZE} bytes")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        fail(f"{path} is not ASCII")
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            fail(f"malformed line {line!r}")
        if key in fields:
            fail(f"{key} appears more than once")
        fields[key] = value
    for key in REQUIRED:
        if key not in fields:
            fail(f"{key} is missing")
    return fields


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: check-vulndb-snapshot.py SNAPSHOT MAX_AGE_DAYS [NOW_UNIX]")
    path = sys.argv[1]
    if not re.fullmatch(r"[0-9]{1,4}", sys.argv[2]):
        sys.exit(f"check-vulndb-snapshot: MAX_AGE_DAYS {sys.argv[2]!r} is not a whole number of days")
    max_age = int(sys.argv[2]) * 86400
    if len(sys.argv) == 4:
        if not re.fullmatch(r"[0-9]{1,12}", sys.argv[3]):
            sys.exit(f"check-vulndb-snapshot: NOW_UNIX {sys.argv[3]!r} is not a time")
        now = int(sys.argv[3])
    else:
        now = int(time.time())

    fields = parse(path)

    raw = fields["fetched_at_unix"]
    if not re.fullmatch(r"[1-9][0-9]{0,11}", raw):
        fail(f"fetched_at_unix {raw!r} is not a decimal integer")
    fetched = int(raw)
    if fetched < EARLIEST:
        fail(f"fetched_at_unix {fetched} is before 2020")
    if fetched > now:
        fail(f"fetched_at_unix {fetched} is in the future (now {now})")
    age = now - fetched
    if age > max_age:
        fail(f"fetched {age // 86400} days ago, limit {max_age // 86400}")

    modified = fields["db_modified"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", modified):
        fail(f"db_modified {modified!r} is not a UTC time")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    try:
        modified_unix = calendar.timegm(time.strptime(modified, fmt))
    except ValueError:
        fail(f"db_modified {modified!r} is not a valid time")
    # strptime accepts seconds 60 and 61; only a time that round-trips to
    # the exact same string is valid.
    if time.strftime(fmt, time.gmtime(modified_unix)) != modified:
        fail(f"db_modified {modified!r} is not a valid time")
    if modified_unix < EARLIEST or modified_unix > fetched:
        fail(f"db_modified {modified} is before 2020 or after the fetch")

    sha = fields["zip_sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        fail(f"zip_sha256 {sha!r} is not a SHA-256")

    print(
        f"== vulnerability database snapshot: fetched_at_unix={fetched} "
        f"({age // 86400} days old) db_modified={modified} zip_sha256={sha}"
    )


if __name__ == "__main__":
    main()
