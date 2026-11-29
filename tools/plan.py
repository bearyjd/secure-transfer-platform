#!/usr/bin/env python3
"""Check the plan, and check a change against the task that claims it.

  plan.py check                     validate tasks/tasks.toml and acceptance/matrix.toml
  plan.py ready                     list tasks whose dependencies are all in DONE (env, comma-separated)
  plan.py ready --git               the same, taking done tasks from commit subjects on origin/main
  plan.py done                      list task ids found in commit subjects on origin/main
  plan.py prompt TASK               print the brief to hand an agent for TASK
  plan.py changes TASK BASE_REF     fail if the diff from BASE_REF touches paths TASK may not touch
  plan.py decision-changes BASE_REF fail if the diff from BASE_REF touches anything but decision records
  plan.py plan-changes BASE_REF     fail if the diff from BASE_REF touches anything but the plan, changes
                                    the protected list, or leaves a plan that fails check
  plan.py required TASK             print the acceptance ids that must pass for TASK to merge
  plan.py promote TASK              add TASK's acceptance ids to acceptance/passing.txt (merge step only)

No third-party packages. Exit status is non-zero on any problem.
"""
import os
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROLES = {"lead", "tests", "implementer", "infra", "human"}
LEVELS = {"L2", "L3", "L4", "L6"}

# A decision pull request (title "D-NN: ...") records an owner decision. It may
# touch only these paths. Anything else is a task's work and needs a task id.
DECISION_PATHS = ("docs/DECISIONS.md", "docs/adr/", "docs/requests/")

# A plan pull request (title "plan: ...") adds or edits tasks and acceptance
# tests. It may touch only these files, may not change the protected list, and
# the plan it leaves must pass check().
PLAN_PATHS = ("tasks/tasks.toml", "acceptance/matrix.toml")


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
    return 1 if errors else 0


def merged():
    """Task ids that have landed: commit subjects on origin/main starting 'T-NNN: '."""
    import re
    out = subprocess.run(["git", "log", "--format=%s", "origin/main"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        sys.exit(1)
    return {m.group(1) for line in out.stdout.splitlines() if (m := re.match(r"(T-[0-9]{3}): ", line))}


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
    if mine:
        lines += ["  - These acceptance tests pass (they exist already and fail today):"]
        lines += [f"      {x['id']}  {x['name']}: {x['expect']}" for x in mine]
    lines += [
        "",
        "If you cannot finish without changing a contract, a test you are judged by, or an",
        "open decision in docs/DECISIONS.md, stop and write docs/requests/" + t["id"] + ".md",
        "explaining what you need and why. Do not work around it.",
    ]
    print("\n".join(lines))
    return 0


def changes(task_id, base):
    protected, tasks, _ = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        return 1
    files = [f for f in out.stdout.splitlines() if f]
    bad = []
    for f in files:
        allowed = any(f == p or f.startswith(p) for p in t["paths"]) or f == f"docs/requests/{task_id}.md"
        guarded = any(f == q or f.startswith(q) for q in protected)
        if not allowed:
            bad.append(f"{f}: outside the paths of {task_id}")
        elif guarded and t["role"] not in ("lead", "tests"):
            bad.append(f"{f}: protected; only the lead may change it")
    for b in bad:
        print("plan: " + b, file=sys.stderr)
    if not bad:
        print(f"plan: {len(files)} changed file(s), all within {task_id}")
    return 1 if bad else 0


def decision_changes(base):
    """Fail closed: an empty diff, a git error or any path outside DECISION_PATHS fails."""
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        return 1
    files = [f for f in out.stdout.splitlines() if f]
    if not files:
        print("plan: a decision change must change at least one decision record", file=sys.stderr)
        return 1
    bad = [f for f in files if not any(f == p or (p.endswith("/") and f.startswith(p)) for p in DECISION_PATHS)]
    for f in bad:
        print(f"plan: {f}: not a decision record; this change needs a task id", file=sys.stderr)
    if not bad:
        print(f"plan: {len(files)} changed file(s), all decision records")
    return 1 if bad else 0


def plan_changes(base):
    """Fail closed: an empty diff, a git error, any path outside PLAN_PATHS, a
    changed protected list or a plan that fails check() fails."""
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("plan: " + out.stderr.strip(), file=sys.stderr)
        return 1
    files = [f for f in out.stdout.splitlines() if f]
    if not files:
        print("plan: a plan change must change the plan", file=sys.stderr)
        return 1
    bad = [f for f in files if f not in PLAN_PATHS]
    for f in bad:
        print(f"plan: {f}: not part of the plan; this change needs a task id", file=sys.stderr)
    if bad:
        return 1
    old = subprocess.run(["git", "show", f"{base}:tasks/tasks.toml"], cwd=ROOT,
                         capture_output=True, text=True)
    if old.returncode != 0:
        print("plan: " + old.stderr.strip(), file=sys.stderr)
        return 1
    try:
        before = tomllib.loads(old.stdout).get("protected")
        after = tomllib.loads((ROOT / "tasks/tasks.toml").read_text()).get("protected")
    except tomllib.TOMLDecodeError as e:
        print(f"plan: tasks/tasks.toml: {e}", file=sys.stderr)
        return 1
    if before != after:
        print("plan: the protected list changed; a plan change may not change it", file=sys.stderr)
        return 1
    if check() != 0:
        return 1
    print(f"plan: {len(files)} changed file(s), all plan records")
    return 0


def passing():
    f = ROOT / "acceptance/passing.txt"
    return [x.strip() for x in f.read_text().split() if x.strip()] if f.exists() else []


def required(task_id):
    """The ratchet: everything that already passes on main, plus this task's own tests.
    Tests owned by unmerged tasks are allowed to fail. L6 tests are done by people."""
    _, tasks, tests = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    manual = {x["id"] for x in tests if x["level"] == "L6"}
    ids = sorted((set(passing()) | set(t["acceptance"])) - manual)
    print(" ".join(ids))
    return 0


def promote(task_id):
    _, tasks, tests = load()
    t = next((x for x in tasks if x["id"] == task_id), None)
    if not t:
        print(f"plan: no task {task_id}", file=sys.stderr)
        return 1
    manual = {x["id"] for x in tests if x["level"] == "L6"}
    ids = sorted((set(passing()) | set(t["acceptance"])) - manual)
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
    if len(argv) == 3 and argv[1] == "promote":
        return promote(argv[2])
    if len(argv) == 4 and argv[1] == "changes":
        return changes(argv[2], argv[3])
    if len(argv) == 3 and argv[1] == "decision-changes":
        return decision_changes(argv[2])
    if len(argv) == 3 and argv[1] == "plan-changes":
        return plan_changes(argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
