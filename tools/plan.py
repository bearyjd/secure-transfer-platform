#!/usr/bin/env python3
"""Check the plan, and check a change against the task that claims it.

  plan.py check                     validate tasks/tasks.toml and acceptance/matrix.toml
  plan.py ready                     list tasks whose dependencies are all in DONE (env, comma-separated)
  plan.py ready --git               the same, taking done tasks from commit subjects on origin/main
  plan.py done                      list task ids found in commit subjects on origin/main
  plan.py prompt TASK               print the brief to hand an agent for TASK
  plan.py changes TASK BASE_REF     fail if the diff from BASE_REF touches paths TASK may not touch, or
                                    (non-lead) changes more of go.mod than its require lines. Besides its
                                    paths a task may touch docs/requests/TASK.md and its unit spec,
                                    docs/units/TASK.toml. Standalone T-008 plan changes are limited
                                    to the four reviewed appends (T-272, T-274, T-275 and T-277; T-273
                                    and T-276; T-278 and T-279; T-281, T-282 and T-283) or the T-272
                                    bundle checker amendment.
  plan.py decision-changes BASE_REF fail if the diff from BASE_REF touches anything but decision records
  plan.py required TASK             print the acceptance ids that must pass for TASK to merge
  plan.py cloud                     print the L4 ids, which the offline gate does not prove
  plan.py promote TASK             add TASK's acceptance ids to acceptance/passing.txt (merge step only)

No third-party packages. Exit status is non-zero on any problem.
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROLES = {"lead", "tests", "implementer", "infra", "human"}
LEVELS = {"L2", "L3", "L4", "L6"}
# The offline gate cannot prove an L4 test, which needs the cloud environment,
# or an L6 test, which a person does. It neither requires nor promotes them.
CLOUD_LEVEL = "L4"
OFFLINE_UNPROVABLE = {CLOUD_LEVEL, "L6"}

# A decision pull request (title "D-NN: ...") records an owner decision. It may
# touch only these paths. Anything else is a task's work and needs a task id.
DECISION_PATHS = ("docs/DECISIONS.md", "docs/adr/", "docs/requests/")

# A task's unit spec, which its tests author commits on the task's branch
# (scripts/unit-input.py). The unit loop reads it from that commit, so a later
# change to the file does not change what the loop reads.
UNIT_SPEC = "docs/units/{}.toml"

# Merged tasks, read from commit subjects. A task is done, so that tasks
# depending on it are ready, only when a subject starts "T-NNN: ". The ratchet
# counts every subject the CI title step accepts, colon or not: it errs towards
# requiring more.
DONE_SUBJECT = r"(T-[0-9]{3}): "
RATCHET_SUBJECT = r"(T-[0-9]{3})"

# One requirement as go writes it: a module path, whose first element holds a
# dot (no go.mod verb does), and a version.
REQUIREMENT = (r"[A-Za-z0-9-]+\.[A-Za-z0-9.-]*(?:/[A-Za-z0-9._~+-]+)*[ \t]+"
               r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def load():
    tasks_doc = tomllib.loads((ROOT / "tasks/tasks.toml").read_text())
    tests_doc = tomllib.loads((ROOT / "acceptance/matrix.toml").read_text())
    return tasks_doc.get("protected", []), tasks_doc.get("task", []), tests_doc.get("test", [])


def check():
    protected, tasks, tests = load()
    errors = []
    ids = [t.get("id") for t in tasks]
    by_id = {t["id"]: t for t in tasks if "id" in t}
    test_ids = [t.get("id") for t in tests]

    for name, seq in (("task", ids), ("test", test_ids)):
        dup = {x for x in seq if seq.count(x) > 1}
        if dup or None in seq:
            errors.append(f"{name} ids must be present and unique: {sorted(str(d) for d in dup)}")

    for t in tasks:
        tid = t.get("id", "?")
        for key in ("title", "role", "depends", "paths", "acceptance", "done"):
            if key not in t:
                errors.append(f"{tid}: missing '{key}'")
        if t.get("role") not in ROLES:
            errors.append(f"{tid}: role must be one of {sorted(ROLES)}")
        for d in t.get("depends", []):
            if d not in by_id:
                errors.append(f"{tid}: depends on unknown task {d}")
        for a in t.get("acceptance", []):
            if a not in test_ids:
                errors.append(f"{tid}: unknown acceptance test {a}")
        if not t.get("paths"):
            errors.append(f"{tid}: must list at least one path")
        if t.get("role") not in ("lead", "tests"):
            for p in t.get("paths", []):
                if any(p.startswith(q) or q.startswith(p) for q in protected):
                    errors.append(f"{tid}: path {p} overlaps a protected path")
        if t.get("role") == "tests":
            for p in t.get("paths", []):
                if not p.startswith("tests/"):
                    errors.append(f"{tid}: a tests task may only touch tests/")

    # No dependency cycles.
    state = {}

    def visit(n, trail):
        if state.get(n) == 2:
            return
        if state.get(n) == 1:
            errors.append("dependency cycle: " + " -> ".join(trail + [n]))
            return
        state[n] = 1
        for d in by_id.get(n, {}).get("depends", []):
            if d in by_id:
                visit(d, trail + [n])
        state[n] = 2

    for n in by_id:
        visit(n, [])

    # Every acceptance test is owned by exactly the task it names, and that
    # task lists it. Tests are never orphaned and never doubly owned.
    for t in tests:
        tid = t.get("id", "?")
        if t.get("level") not in LEVELS:
            errors.append(f"{tid}: level must be one of {sorted(LEVELS)}")
        owner = t.get("task")
        if owner not in by_id:
            errors.append(f"{tid}: owning task {owner} does not exist")
        elif tid not in by_id[owner].get("acceptance", []):
            errors.append(f"{tid}: task {owner} does not list it under acceptance")
    for t in tasks:
        for a in t.get("acceptance", []):
            owner = next((x.get("task") for x in tests if x.get("id") == a), None)
            if owner != t.get("id"):
                errors.append(f"{t.get('id')}: lists {a}, which the matrix assigns to {owner}")

    # An implementer's code must not be merged before the tests that judge it exist.
    test_tasks = {t["id"] for t in tasks if t.get("role") == "tests"}

    def ancestors(n, seen=None):
        seen = seen or set()
        for d in by_id.get(n, {}).get("depends", []):
            if d not in seen:
                seen.add(d)
                ancestors(d, seen)
        return seen

    for t in tasks:
        if t.get("role") == "implementer" and t.get("acceptance") and not (ancestors(t["id"]) & test_tasks):
            errors.append(f"{t['id']}: has acceptance tests but depends on no tests task")

    for e in errors:
        print("plan: " + e, file=sys.stderr)
    if not errors:
        print(f"plan: ok ({len(tasks)} tasks, {len(tests)} acceptance tests)")
        if cloud_ids(tests):
            print(unproven(tests))
    return 1 if errors else 0


def history(*args):
    """git's answer to a question about history. Exits 1 if git cannot give one."""
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        sys.exit(1)
    return out.stdout


def merged(subject=DONE_SUBJECT):
    """Task ids that have landed: commit subjects on origin/main starting as
    `subject` says. Exits 1 without origin/main, on a git error, or in a
    shallow clone, whose log stops short without saying so."""
    if history("rev-parse", "--is-shallow-repository").strip() != "false":
        print("plan: shallow repository: cannot tell which tasks are merged; fetch the full history",
              file=sys.stderr)
        sys.exit(1)
    # The full ref name, so a local branch or tag called origin/main cannot stand in.
    out = history("log", "--format=%s", "refs/remotes/origin/main", "--")
    return {m.group(1) for line in out.splitlines() if (m := re.match(subject, line))}


def ready(from_git=False):
    _, tasks, _ = load()
    done = merged() if from_git else {x for x in os.environ.get("DONE", "").split(",") if x}
    for t in tasks:
        if t["id"] not in done and set(t["depends"]) <= done and t["role"] != "human":
            print(f"{t['id']}  {t['role']:<12} {t['title']}")
    return 0


def prompt(task_id):
    protected, tasks, tests = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    mine = [x for x in tests if x["id"] in t["acceptance"]]
    lines = [
        f"You are working on task {t['id']}: {t['title']}.",
        "",
        "Read AGENTS.md first and follow it exactly.",
        "",
        "You may change only these paths:",
        *[f"  - {p}" for p in t["paths"]],
        "",
        "Done means:",
        f"  - {t['done']}",
        "  - `scripts/gate.sh " + t["id"] + " origin/main` exits 0.",
    ]
    offline = [x for x in mine if x["level"] != CLOUD_LEVEL]
    if offline:
        lines += ["  - These acceptance tests pass (they exist already and fail today):"]
        lines += [f"      {x['id']}  {x['name']}: {x['expect']}" for x in offline]
    in_cloud = [x for x in mine if x["level"] == CLOUD_LEVEL]
    if in_cloud:
        lines += ["", "The offline gate does not judge these L4 tests; they stay unproven until a cloud run:"]
        lines += [f"      {x['id']}  {x['name']}: {x['expect']}" for x in in_cloud]
    lines += [
        "",
        "If you cannot finish without changing a contract, a test you are judged by, or an",
        "open decision in docs/DECISIONS.md, stop and write docs/requests/" + t["id"] + ".md",
        "explaining what you need and why. Do not work around it.",
    ]
    print("\n".join(lines))
    return 0


def within(path, entries):
    """An entry ending in "/" is a directory and covers what is under it; any
    other entry is one file and covers only itself."""
    return any(path == e or (e.endswith("/") and path.startswith(e)) for e in entries)


def other_lines(text):
    """The lines of a go.mod that are not requirements, without comments and
    blank lines. A line this does not recognise as a requirement is kept."""
    kept, block = [], False
    # Split on newlines only, as go does.
    for raw in text.split("\n"):
        line = raw.split("//", 1)[0].strip(" \t\r")
        if not line:
            continue
        if block and line == ")":
            block = False
        elif block:
            if not re.fullmatch(REQUIREMENT, line):
                kept.append(line)
        elif re.fullmatch(r"require[ \t]*\(", line):
            block = True
        elif not re.fullmatch(r"require[ \t]+" + REQUIREMENT, line):
            kept.append(line)
    if block:
        kept.append("require (")  # never closed
    return kept


def gomod_other_lines(rev):
    """other_lines of go.mod at rev; empty if rev has no go.mod. Exits 1 if
    go.mod cannot be read."""
    entry = history("ls-tree", rev, "--", "go.mod")
    if not entry:
        return []
    # Bytes: text mode would turn a carriage return into a newline.
    out = subprocess.run(["git", "cat-file", "blob", f"{rev}:go.mod"], cwd=ROOT, capture_output=True)
    try:
        text = out.stdout.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if out.returncode != 0 or text is None or entry.split()[0] not in ("100644", "100755"):
        print("plan: go.mod: not a readable UTF-8 regular file", file=sys.stderr)
        sys.exit(1)
    return other_lines(text)


def gomod_problems(base):
    """What a non-lead change does to go.mod beyond its require lines. Other
    directives change what the gate compiles and tests: ignore hides packages
    from ./..., replace swaps a module's code, go and godebug change behaviour."""
    fork = history("merge-base", base, "HEAD").strip()
    old, new = gomod_other_lines(fork), gomod_other_lines("HEAD")
    if old == new:
        return []
    why = "only require lines may change outside a lead task"
    found = [f"go.mod: added {x!r}; {why}" for x in new if x not in old]
    found += [f"go.mod: removed {x!r}; {why}" for x in old if x not in new]
    return found or [f"go.mod: lines reordered or repeated; {why}"]


def not_regular(path):
    """Whether HEAD holds path as something other than a regular file. A path
    HEAD does not hold, a deleted file, is not one."""
    entry = history("--literal-pathspecs", "ls-tree", "HEAD", "--", path)
    return bool(entry) and entry.split()[0] not in ("100644", "100755")


# Owner review remains mandatory under /tasks/ in CODEOWNERS. A batch
# grants no standing plan-writing permission to T-008. A later batch needs
# a new review of its roles, dependencies and writable paths.
PLAN_PATH = "tasks/tasks.toml"
ROADMAP = {
    "T-272": ("lead", ["T-011", "T-041", "T-120", "T-140"], [
        "internal/crypto/mtls/", "tests/acceptance/netkit/", "tests/acceptance/at14_test.go",
        "tests/acceptance/control_test.go", "tests/acceptance/gateway_test.go",
        "tests/acceptance/promotion_test.go", "tests/acceptance/receiver_test.go",
        "tests/soak/world_test.go", "tests/end-to-end/bench_test.go",
        "deploy/podman/appliance.py", "deploy/podman/tests/test_appliance.py"]),
    "T-274": ("lead", ["T-231"], [".paseo/plugins/playbooks/", "docs/PROCESS.md", "Makefile"]),
    "T-275": ("tests", ["T-202", "T-220", "T-271"], ["tests/gate-selftest/"]),
    "T-277": ("infra", ["T-120", "T-155", "T-263"], ["deploy/release/"]),
}
# The next batch, approved by the owner on 2026-12-22.
ROADMAP_2 = {
    "T-273": ("tests", ["T-040", "T-041", "T-042"], ["tests/acceptance/"]),
    "T-276": ("infra", ["T-120", "T-269"], [
        "THIRD-PARTY-NOTICES.md", "deploy/podman/Containerfile",
        "deploy/podman/Containerfile.containerignore", "deploy/podman/README.md",
        "deploy/podman/tests/test_notices.py", "CHANGELOG.md", "docs/ROADMAP.md"]),
}
# The third batch, approved by the owner on 2026-12-23.
ROADMAP_3 = {
    "T-278": ("lead", ["T-120"], [
        "clapet/sim/egress.c", "clapet/tests/test_egress.c", "clapet/Makefile",
        "clapet/docs/CDS-INTEGRATION.md"]),
    "T-279": ("implementer", ["T-011", "T-120"], [
        "cmd/control/", "cmd/gateway/", "cmd/opener/", "cmd/promotion/", "cmd/receiver/",
        "cmd/source/", "cmd/transferctl/", "internal/audit/", "internal/authorization/check/",
        "internal/fileio/", "internal/routing/", "internal/storage/", "deploy/podman/demotool/",
        "docs/CODEMAP.md", "docs/requests/T-011.md", "docs/reviews/dossiers/crypto-mtls.md"]),
}
# The fourth batch. The owner approved publishing its work on 2026-12-24.
ROADMAP_4 = {
    "T-281": ("lead", ["T-050", "T-080", "T-153", "T-279"], [
        "cmd/control/", "cmd/opener/", "cmd/receiver/", "cmd/source/",
        "config/receiver-high.example.yaml", "config/receiver-low.example.yaml", "internal/api/",
        "internal/authorization/wire/", "internal/manifest/", "internal/receipts/",
        "internal/storage/", "docs/ACCEPTANCE.md", "docs/THREAT-MODEL.md", "docs/requests/T-080.md"]),
    "T-282": ("lead", ["T-278"], [
        "clapet/sim/", "clapet/tests/", "clapet/docs/", "clapet/Makefile", "clapet/README.md"]),
    "T-283": ("lead", ["T-120", "T-260", "T-265"], [
        "deploy/lab/runner.py", "deploy/lab/tests/test_lab.py", "deploy/podman/README.md",
        "deploy/podman/appliance.py", "deploy/podman/tests/test_placement.py", "docs/MULTIHOST.md",
        "docs/PROCESS.md"]),
}


def bundle_amendment(before, after, old, new):
    """Only the reviewed T-272 paths line may gain the host bundle checker."""
    matches = [t for t in old["task"] if t["id"] == "T-272"]
    if len(matches) != 1:
        return False
    task = matches[0]
    if (task["role"], task["depends"], task["paths"]) != ROADMAP["T-272"]:
        return False
    # Require the exact source edit as well as the parsed change. In particular
    # a matching line in a comment or string cannot authorize another change.
    def paths_line(paths):
        return f"paths = {json.dumps(paths)}\n".encode()

    line = paths_line(task["paths"])
    amended = dict(task, paths=[*task["paths"], "deploy/hosts/certs/bundle.go"])
    if before.count(line) != 1 or after != before.replace(line, paths_line(amended["paths"])):
        return False
    return new == dict(old, task=[amended if t is task else t for t in old["task"]])


def roadmap_changes(task_id, base, files):
    """Check committed bytes before trusting any task permissions in the checkout."""
    def reject(reason):
        print(f"plan: {PLAN_PATH}: {reason}", file=sys.stderr)
        return 1

    if task_id != "T-008" or files != [PLAN_PATH]:
        return reject("only a standalone T-008 roadmap change is allowed")
    path = ROOT / PLAN_PATH
    if path.is_symlink() or not path.is_file():
        return reject("expected a regular plan file")
    for ref in (base, "HEAD"):
        if not history("ls-tree", ref, "--", PLAN_PATH).startswith("100644 blob "):
            return reject("expected a regular non-executable plan at base and HEAD")
    before = subprocess.check_output(["git", "show", f"{base}:{PLAN_PATH}"], cwd=ROOT)
    after = subprocess.check_output(["git", "show", f"HEAD:{PLAN_PATH}"], cwd=ROOT)
    if path.read_bytes() != after:
        return reject("the checkout must match the committed plan")
    try:
        old = tomllib.loads(before.decode())
        new = tomllib.loads(after.decode())
    except (UnicodeError, tomllib.TOMLDecodeError):
        return reject("invalid plan encoding or TOML")
    if not any(t.get("id") == task_id and t.get("role") == "lead" for t in old.get("task", [])):
        return reject("the base must define T-008 as a lead task")
    if not after.startswith(before):
        if not bundle_amendment(before, after, old, new):
            return reject("only the T-272 bundle checker may amend the existing plan")
        return check()
    # A TOML append can still add fields to the last existing task.
    count = len(old["task"])
    added = new["task"][count:]
    if dict(new, task=new["task"][:count]) != old:
        return reject("existing task definitions and protections must stay unchanged")
    # One whole batch at a time: never a part of one, nor two together.
    ids = [t.get("id") for t in added]
    batch = next((b for b in (ROADMAP, ROADMAP_2, ROADMAP_3, ROADMAP_4) if ids == list(b)), None)
    if batch is None:
        return reject("expected exactly T-272, T-274, T-275 and T-277, or T-273 and T-276, or T-278 and T-279, "
                      "or T-281, T-282 and T-283, in order")
    for t in added:
        tid = t["id"]
        if (set(t) != {"id", "title", "role", "depends", "paths", "acceptance", "done"}
                or (t["role"], t["depends"], t["paths"]) != batch[tid]
                or t["acceptance"] != []
                or any(not isinstance(t[k], str) or not t[k].strip() for k in ("title", "done"))):
            return reject(f"{tid} does not match the reviewed scope")
    return check()


def changes(task_id, base):
    # --no-renames: a file moved into the task's paths is also a deletion where it was.
    out = subprocess.run(["git", "diff", "--name-only", "--no-renames", f"{base}...HEAD"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        return 1
    files = [f for f in out.stdout.splitlines() if f]
    if PLAN_PATH in files:
        return roadmap_changes(task_id, base, files)
    protected, tasks, _ = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    bad = []
    spec = UNIT_SPEC.format(task_id)
    for f in files:
        allowed = within(f, t["paths"]) or f in (f"docs/requests/{task_id}.md", spec)
        guarded = any(f == q or f.startswith(q) for q in protected)
        if not allowed:
            bad.append(f"{f}: outside the paths of {task_id}")
        elif f == spec and not_regular(f):
            bad.append(f"{f}: the unit spec must be a regular file")
        elif guarded and t["role"] not in ("lead", "tests"):
            bad.append(f"{f}: protected; only the lead may change it")
        elif f.endswith("/go.mod") and t["role"] != "lead":
            bad.append(f"{f}: a nested go.mod hides its directory from ./...; only a lead task may change one")
    if t["role"] != "lead":
        bad += gomod_problems(base)
    for b in bad:
        print("plan: " + b, file=sys.stderr)
    if not bad:
        print(f"plan: {len(files)} changed file(s), all within {task_id}")
    return 1 if bad else 0


def decision_changes(base):
    """Fail closed: an empty diff, a git error, any path outside DECISION_PATHS,
    or anything but a regular file (a symbolic link, a submodule) fails."""
    out = subprocess.run(["git", "diff", "--raw", "-z", "--no-renames", f"{base}...HEAD"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        return 1
    # Each entry is ":old_mode new_mode old_oid new_oid status" then the path.
    fields = out.stdout.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    if len(fields) % 2:
        print("plan: cannot read git diff --raw output", file=sys.stderr)
        return 1
    entries = []
    for meta, path in zip(fields[0::2], fields[1::2]):
        parts = meta.split()
        if len(parts) != 5 or not parts[0].startswith(":") or not path:
            print("plan: cannot read git diff --raw output", file=sys.stderr)
            return 1
        entries.append((parts[1], path))
    files = [f for _, f in entries]
    if not files:
        print("plan: a decision change must change at least one decision record", file=sys.stderr)
        return 1
    bad = [f for f in files if not within(f, DECISION_PATHS)]
    for f in bad:
        print(f"plan: {f}: not a decision record; this change needs a task id", file=sys.stderr)
    # 000000 is a deletion; anything else must be a regular file.
    odd = [(m, f) for m, f in entries if f not in bad and m not in ("000000", "100644", "100755")]
    for m, f in odd:
        print(f"plan: {f}: mode {m} is not a regular file; a decision record must be one", file=sys.stderr)
    bad += [f for _, f in odd]
    if not bad:
        print(f"plan: {len(files)} changed file(s), all decision records")
    return 1 if bad else 0


def passing():
    f = ROOT / "acceptance/passing.txt"
    return [x.strip() for x in f.read_text().split() if x.strip()] if f.exists() else []


def offline_unprovable(tests):
    return {x["id"] for x in tests if x["level"] in OFFLINE_UNPROVABLE}


def cloud_ids(tests):
    return sorted(x["id"] for x in tests if x["level"] == CLOUD_LEVEL)


def unproven(tests):
    """What a passing offline run leaves unproven."""
    return (f"plan: NOT PROVEN: {' '.join(cloud_ids(tests))} (L4, cloud system test). The offline gate does "
            "not require them; they are unproven until a cloud run exists (plan.py cloud).")


def required(task_id):
    """The ratchet: the ids in acceptance/passing.txt, those of every task with a
    commit subject on origin/main starting with its id, and this task's own. Tests owned by unmerged tasks are allowed
    to fail. L4 tests need a cloud run and L6 tests a person: neither is required.
    Prints the ids and nothing else, on either stream, so that a caller that
    joins the two still reads only ids; check says what is left unproven."""
    _, tasks, tests = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    landed = merged(RATCHET_SUBJECT)
    ratchet = set(passing()) | {a for x in tasks if x["id"] in landed for a in x["acceptance"]}
    ids = sorted((ratchet | set(t["acceptance"])) - offline_unprovable(tests))
    print(" ".join(ids))
    return 0


def cloud():
    """The ids a cloud run has to prove. Nothing runs them today."""
    _, _, tests = load()
    if cloud_ids(tests):
        print(unproven(tests), file=sys.stderr)
    print(" ".join(cloud_ids(tests)))
    return 0


def promote(task_id):
    _, tasks, tests = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    ids = sorted((set(passing()) | set(t["acceptance"])) - offline_unprovable(tests))
    if cloud_ids(tests):
        print(unproven(tests))
    (ROOT / "acceptance/passing.txt").write_text("\n".join(ids) + ("\n" if ids else ""))
    print(f"plan: {len(ids)} acceptance test(s) now required on main")
    return 0


def main(argv):
    if len(argv) == 2 and argv[1] == "check":
        return check()
    if len(argv) == 2 and argv[1] == "ready":
        return ready()
    if len(argv) == 3 and argv[1] == "ready" and argv[2] == "--git":
        return ready(from_git=True)
    if len(argv) == 2 and argv[1] == "done":
        print("\n".join(sorted(merged())))
        return 0
    if len(argv) == 3 and argv[1] == "prompt":
        return prompt(argv[2])
    if len(argv) == 3 and argv[1] == "required":
        return required(argv[2])
    if len(argv) == 2 and argv[1] == "cloud":
        return cloud()
    if len(argv) == 3 and argv[1] == "promote":
        return promote(argv[2])
    if len(argv) == 4 and argv[1] == "changes":
        return changes(argv[2], argv[3])
    if len(argv) == 3 and argv[1] == "decision-changes":
        return decision_changes(argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
