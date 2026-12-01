"""T-241: shared by the scripts of the escape_fix playbook. A module, not a
step; its scripts hand it their lib (units_lib).

escape_fix is docs/PROCESS.md section 10 as steps: a defect found at a level
above the one that could have caught it gets the lower-level test first, shown
to fail on the code as it is, and only then the fix. make verify-red
(tools/verifyred) runs the tests; running it here is a provisional choice
(docs/requests/T-241.md).
"""
import re

BASE = "origin/main"
ESCAPE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
# The levels of docs/PROCESS.md section 10 above those the gate runs.
FOUND_LEVEL = re.compile(r"L[456]")
# The most tests a regression commit may add, and the room their names take.
MAX_TESTS = 20
TESTS_ROOM = 1500
# One test as the tests output lists it: its directory, a colon, its name.
TEST = re.compile(r"[A-Za-z0-9_./-]+:[^\s,:]+")
VERIFY_RED = ("--no-print-directory", "verify-red", f"BASE={BASE}")


def inputs(lib):
    """(task, escape id, found level) of the run."""
    return (lib.env("PLAYBOOK_INPUT_TASK_ID", lib.TASK),
            lib.env("PLAYBOOK_INPUT_ESCAPE_ID", ESCAPE_ID),
            lib.env("PLAYBOOK_INPUT_FOUND_LEVEL", FOUND_LEVEL))


def misnamed(lib, root, task, old, new):
    """Why the commits after old up to new cannot be taken as the task's, or
    None: there must be one, and each must start with the task id."""
    said = lib.git(root, "log", "--format=%s", f"{old}..{new}", "--").decode("utf-8", "replace").splitlines()
    others = [s for s in said if not s.startswith(f"{task}: ")]
    if others:
        return f"every commit message must start with '{task}: ': {' / '.join(others)}"
    return None if said else f"there is no commit after {old}"


def key(found):
    """(directory, name) as one word of the tests output."""
    return f"{found[0]}:{found[1]}"


def verify_red(lib, metrics, root):
    """Run make verify-red; its status, last lines and what it said of the added
    tests. make must read the Makefile and no other file."""
    shadow = lib.shadowing(root)
    if shadow:
        raise lib.Refused(shadow)
    seen = metrics.RedOutput()
    status, tail = lib.stream([*lib.MAKE, *VERIFY_RED], root, watch=seen.line)
    return status, tail, seen
