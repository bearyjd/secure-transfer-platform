#!/usr/bin/env python3
"""Checks of the gate self-test runner itself (scripts/gate-selftest.py).

    python3 -I scripts/gate-selftest-check.py

Each check breaks a scratch copy on purpose, in a way that must not count
as a fixture getting its verdict, and requires the runner to fail the case
(or reject the manifest) with the stated reason. Controls run the same
cases unbroken and require them to pass, so a failure cannot come from
something else. Only the title and decision stages run here, plus manifest
validation: nothing needs the toolchain image or the network.

Exits 0 only if every check holds.
"""

import importlib.util
import pathlib
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ".github/workflows/gate.yml"

DECISION_RUN = '''          git checkout "$BASE" -- tools
          python3 tools/plan.py decision-changes "$BASE"
'''
LATER_FAILING_STEP = '''      - name: Unrelated later step
        if: steps.task.outputs.kind == 'decision'
        run: |
          echo "unrelated failure"
          exit 1
'''
AFTER_DECISION_STEP = "      - name: Use the base branch's gate unless this is a lead or tests task\n"
WORKFLOW_DEFAULTS = '''defaults:
  run:
    working-directory: no-such-dir
'''
JOB_DEFAULTS = '''    defaults:
      run:
        working-directory: no-such-dir
'''
JOB_LINE = "    runs-on: ubuntu-24.04\n"


def load_runner():
    # No scripts/__pycache__: the runner copies untracked files into each
    # scratch copy.
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("gate_selftest", ROOT / "scripts/gate-selftest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise AssertionError(f"{WORKFLOW} no longer holds exactly one {old!r}; update this check")
    return text.replace(old, new)


def workflow_edit(old, new):
    def alter(root):
        f = root / WORKFLOW
        f.write_text(replace_once(f.read_text(encoding="utf-8"), old, new), encoding="utf-8")
    return alter


def edits(*alters):
    def alter(root):
        for a in alters:
            a(root)
    return alter


def decision_step(script):
    return workflow_edit(DECISION_RUN, script)


# (name, case, alteration or None, expected verdict, text the detail must hold)
CHECKS = [
    ("control: decision case unbroken", "decision-touches-gate", None, "PASS", ""),
    ("control: title case unbroken", "title-missing", None, "PASS", ""),
    ("decision step swallows the checker's status",
     "decision-touches-gate",
     decision_step('          git checkout "$BASE" -- tools\n'
                   '          python3 tools/plan.py decision-changes "$BASE" || true\n'),
     "FAIL", "swallowed the checker's verdict"),
    ("decision step swallows the status and a later step fails for an unrelated reason",
     "decision-touches-gate",
     edits(decision_step('          git checkout "$BASE" -- tools\n'
                         '          python3 tools/plan.py decision-changes "$BASE" || true\n'),
           workflow_edit(AFTER_DECISION_STEP, LATER_FAILING_STEP + AFTER_DECISION_STEP)),
     "FAIL", "swallowed the checker's verdict"),
    ("decision step redirects the checker's output",
     "decision-touches-gate",
     decision_step('          git checkout "$BASE" -- tools\n'
                   '          python3 tools/plan.py decision-changes "$BASE" > /dev/null\n'),
     "FAIL", "did not print"),
    ("decision step prints the checker's output but fails on its own",
     "decision-touches-gate",
     decision_step('          git checkout "$BASE" -- tools\n'
                   '          python3 tools/plan.py decision-changes "$BASE" || true\n'
                   '          exit 1\n'),
     "FAIL", "its failure is not the checker's"),
    ("decision step judges by output, not by the checker's status",
     "decision-touches-gate",
     decision_step('          git checkout "$BASE" -- tools\n'
                   '          out="$(python3 tools/plan.py decision-changes "$BASE")" || true\n'
                   '          printf \'%s\\n\' "$out"\n'
                   '          [ -z "$out" ]\n'),
     "FAIL", "its failure is not the checker's"),
    ("workflow-level defaults.run.working-directory (decision case)",
     "decision-touches-gate", workflow_edit("jobs:\n", WORKFLOW_DEFAULTS + "jobs:\n"),
     "FAIL", "unsupported workflow"),
    ("workflow-level defaults.run.working-directory (title case)",
     "title-missing", workflow_edit("jobs:\n", WORKFLOW_DEFAULTS + "jobs:\n"),
     "FAIL", "unsupported workflow"),
    ("job-level defaults.run.working-directory (decision case)",
     "decision-touches-gate", workflow_edit(JOB_LINE, JOB_LINE + JOB_DEFAULTS),
     "FAIL", "unsupported workflow"),
    ("job-level defaults.run.working-directory (title case)",
     "title-missing", workflow_edit(JOB_LINE, JOB_LINE + JOB_DEFAULTS),
     "FAIL", "unsupported workflow"),
    ("workflow-level env",
     "title-missing", workflow_edit("jobs:\n", "env:\n  TITLE: T-060: x\njobs:\n"),
     "FAIL", "unsupported workflow"),
]


def run_check(gs, cases, files, env, workdir, name, case_name, alter):
    case = next(c for c in cases if c["name"] == case_name)
    d = workdir / str(len(list(workdir.iterdir())))
    d.mkdir()
    try:
        return gs.run_case(case, files, d, env, alter)
    except gs.CaseError as e:
        return "FAIL", str(e)


def manifest_checks(gs, workdir):
    """A blank or whitespace-only expected line must be rejected when the
    manifest is read."""
    results = []
    src = gs.FIXTURES / "cases.toml"
    text = src.read_text(encoding="utf-8")
    old = "lines = ['title must start with a task id, or with a decision id such as \"D-27: \"'] }"
    for label, lines in (("an empty", '""'), ("a whitespace-only", '"  \\t "'),
                         ("a blank (among real lines)", '"title must start with a task id", ""')):
        d = workdir / f"fixtures-{len(results)}"
        shutil.copytree(gs.FIXTURES, d)
        if text.count(old) < 1:
            raise AssertionError("cases.toml no longer holds the title line; update this check")
        (d / "cases.toml").write_text(text.replace(old, f"lines = [{lines}] }}", 1), encoding="utf-8")
        try:
            gs.load_cases(d)
            results.append((f"manifest with {label} expected line", False, "the manifest was accepted"))
        except gs.CaseError as e:
            ok = "is blank" in str(e)
            results.append((f"manifest with {label} expected line", ok, str(e).splitlines()[-1].strip()))
    return results


def main():
    gs = load_runner()
    env = gs.environment()
    cases = gs.load_cases(gs.FIXTURES)
    files = gs.tree_files(env)
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="gate-selftest-check-"))
    failed = 0
    try:
        for name, case_name, alter, want, needle in CHECKS:
            verdict, detail = run_check(gs, cases, files, env, workdir, name, case_name, alter)
            ok = verdict == want and needle in detail
            failed += not ok
            print(f"gate-selftest-check: {'ok' if ok else 'BROKEN'}: {name}: runner said {verdict}: "
                  f"{detail.splitlines()[0] if detail else ''}", flush=True)
            if not ok:
                print(f"  expected {want}" + (f" mentioning {needle!r}" if needle else "") + f"; got:\n  {detail}")
        for name, ok, detail in manifest_checks(gs, workdir):
            failed += not ok
            print(f"gate-selftest-check: {'ok' if ok else 'BROKEN'}: {name}: {detail}", flush=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    if failed:
        print(f"gate-selftest-check: FAIL: {failed} check(s) of the runner did not hold")
        return 1
    print("gate-selftest-check: PASS: the runner fails every broken copy and passes the controls")
    return 0


if __name__ == "__main__":
    sys.exit(main())
