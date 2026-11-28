"""Check that every required acceptance test ran and passed.

    go test -json ... > events.json
    python3 -I scripts/check-acceptance.py events.json AT-01 AT-02 ...

Reads the test2json event stream that `go test -json` wrote. Each id AT-NN
names the test function Test_AT_NN. Fails unless, for every id, there is an
event with Action "pass" whose Test field is exactly that name, and no
event with Action "fail" or "skip" for it, in any package. A line that is
not a JSON event fails the check too.
"""

import json
import re
import sys


def fail(msg):
    sys.exit("verify-acceptance: " + msg)


def main():
    if len(sys.argv) < 3:
        fail("usage: check-acceptance.py EVENTS ID...")
    path, ids = sys.argv[1], sys.argv[2:]
    names = {}
    for test_id in ids:
        if not re.fullmatch(r"AT-[0-9]+", test_id):
            fail(f"{test_id!r} is not an acceptance test id")
        names["Test_" + test_id.replace("-", "_")] = test_id

    outcomes = {name: set() for name in names}
    try:
        with open(path, encoding="utf-8") as f:
            for number, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    fail(f"{path}:{number} is not a JSON event: {line.rstrip()!r}")
                if not isinstance(event, dict):
                    fail(f"{path}:{number} is not a JSON event")
                test, action = event.get("Test"), event.get("Action")
                if test in outcomes and action in ("pass", "fail", "skip"):
                    outcomes[test].add(action)
    except (OSError, UnicodeDecodeError) as e:
        fail(f"cannot read {path}: {e}")

    bad = []
    for name, seen in outcomes.items():
        if seen != {"pass"}:
            got = ", ".join(sorted(seen)) or "did not run"
            bad.append(f"{names[name]} ({name}): {got}")
    if bad:
        fail("required tests did not run and pass: " + "; ".join(bad))
    print("verify-acceptance: " + " ".join(ids) + " pass")


if __name__ == "__main__":
    main()
