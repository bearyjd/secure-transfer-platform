#!/usr/bin/env python3
"""Checks of the gate self-test runner itself (scripts/gate-selftest.py).

    python3 -I scripts/gate-selftest-check.py

Each check breaks a scratch copy on purpose, in a way that must not count
as a fixture getting its verdict, and requires the runner to fail the case
(or reject the manifest) with the stated reason. Controls run the same
cases unbroken and require them to pass, so a failure cannot come from
something else. Only the title and decision stages run here, the
known-good task case's real run of the workflow's steps up to the moment
its Gate step would start, with the whole tree compared there
(run_case(stop_at_gate=True)), a Gate step that must fail on its own
without the image, the output size limits, manifest validation (the size
limit included), and case preparation with symbolic links planted in the
scratch copy (a sentinel outside it must stay unchanged): nothing needs the
toolchain image or the network.

Exits 0 only if every check holds.
"""

import contextlib
import importlib.util
import io
import os
import pathlib
import shutil
import subprocess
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
TITLE_STEP_LINE = "      - name: Task id from the title\n"
EARLIER_FAILING_STEP = '''      - name: Unrelated earlier step
        run: |
          echo "unrelated earlier failure"
          exit 1
'''
FETCH_DEPTH = "          fetch-depth: 0\n"
TASK_KIND = '          echo "kind=task" >> "$GITHUB_OUTPUT"\n'
TASK_ID = '          echo "id=$id" >> "$GITHUB_OUTPUT"\n'
GATE_IF = "      - name: Gate\n        if: steps.task.outputs.kind == 'task'\n"
GATE_NAME = "      - name: Gate\n"
GATE_RUN = '        run: scripts/gate.sh "${{ steps.task.outputs.id }}" "origin/${{ github.base_ref }}"\n'
# The Gate script split across two lines with no continuation: gate.sh runs
# with the task id alone, then "origin/main" runs as a command.
GATE_RUN_SPLIT = ('        run: |\n'
                  '          scripts/gate.sh "${{ steps.task.outputs.id }}"\n'
                  '          "origin/${{ github.base_ref }}"\n')
REMOVE_PACKAGE_STEP = '''      - name: Tidy the workspace
        if: steps.task.outputs.kind == 'task'
        run: rm -rf internal/printer/selftestprint
'''
RESTORE = '            git checkout "$BASE" -- scripts tools Makefile acceptance tasks clapet\n'
TITLE_FIRST = '''          if printf '%s' "$TITLE" | grep -qE '^D-[0-9]{2}: '; then\n'''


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


def change_file(rel):
    """Change rel in the copy, as a pull request that edits the gate's own
    files would: the workflow must put BASE's back before Gate."""
    def alter(root):
        with open(root / rel, "ab") as f:
            f.write(b"\n# gate-selftest-check: changed by the pull request\n")
    return alter


def add_file(rel):
    def alter(root):
        (root / rel).write_text("# gate-selftest-check: added by the pull request\n", encoding="utf-8")
    return alter


def title_prints(script):
    """The title step runs script(the runner) first; script is called when
    the copy is altered, so it reads the runner's limits as they are."""
    def alter(root):
        workflow_edit(TITLE_FIRST, script(RUNNER[0]) + TITLE_FIRST)(root)
    return alter


def first_tracked(prefix):
    out = subprocess.run(["git", "ls-files", "-z", "--", prefix], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout
    files = [f for f in out.split("\0") if f and not (ROOT / f).is_symlink()]
    if not files:
        raise AssertionError(f"no tracked file under {prefix}; update this check")
    return files[0]


# The runner module, once main() has loaded it.
RUNNER = []
CLAPET_FILE = first_tracked("clapet")


# (name, case, alteration or None, expected verdict, text the detail must
# hold[, "FULL": run the Gate step too])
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
    # The known-good case is judged by the gate stage. Here it runs the
    # workflow's steps up to the moment Gate would start (no toolchain image
    # needed), except where a check is marked FULL: that one runs the Gate
    # step too, and must fail without needing the image.
    ("control: known-good task title dispatched as T-060", "known-good", None,
     "PASS", "kind=task id=T-060; the workflow reached Gate on the change with BASE's gate files "
     "(role implementer)"),
    ("control: known-good with gate files changed and restored by the workflow",
     "known-good", edits(change_file("scripts/gate.sh"), change_file("tools/plan.py"),
                         change_file(CLAPET_FILE)),
     "PASS", "the workflow reached Gate on the change with BASE's gate files"),
    ("Gate step disabled (if: false)",
     "known-good", workflow_edit(GATE_IF, "      - name: Gate\n        if: false\n"),
     "FAIL", "never reached Gate"),
    ("Gate script split across two lines without a continuation",
     "known-good", workflow_edit(GATE_RUN, GATE_RUN_SPLIT),
     "FAIL", "the step rejected the change (exit", "FULL"),
    ("a step before Gate removes the known-good package",
     "known-good", workflow_edit(GATE_NAME, REMOVE_PACKAGE_STEP + GATE_NAME),
     "FAIL", "internal/printer/selftestprint/header.go: missing; the workflow changed the change"),
    ("implementer BASE restoration removed (scripts/gate.sh changed)",
     "known-good", edits(change_file("scripts/gate.sh"), workflow_edit(RESTORE, "            true\n")),
     "FAIL", "did not restore scripts/gate.sh from BASE (contents differ)"),
    ("implementer BASE restoration leaves out clapet (a clapet file changed)",
     "known-good", edits(change_file(CLAPET_FILE), workflow_edit(RESTORE, RESTORE.replace(" clapet", ""))),
     "FAIL", f"did not restore {CLAPET_FILE} from BASE"),
    ("tools/plan.py and scripts/gate.sh changed, only tools/ and part of scripts/ restored",
     "known-good", edits(change_file("tools/plan.py"), change_file("scripts/gate.sh"),
                         workflow_edit(RESTORE, RESTORE.replace(" scripts ", " scripts/gate-selftest.py "))),
     "FAIL", "did not restore scripts/gate.sh from BASE (contents differ)"),
    ("a file added under tools/ that the restoration leaves in place",
     "known-good", edits(change_file("tools/plan.py"), add_file("tools/extra.py")),
     "FAIL", "did not restore tools/extra.py from BASE (extra, not in BASE)"),
    ("title step prints more than the output limit",
     "title-missing",
     title_prints(lambda gs: f"          head -c {gs.MAX_OUTPUT_BYTES + 1} /dev/zero | tr '\\0' x\n"),
     "FAIL", "over the size limit of a fixture's output"),
    ("title step prints a go test -json event line over the line limit",
     "title-missing",
     title_prints(lambda gs: "          printf '{\"Action\":\"output\",\"Output\":\"'\n"
                             f"          head -c {gs.MAX_EVENT_LINE_BYTES + 1} /dev/zero | tr '\\0' x\n"
                             "          printf '\"}\\n'\n"),
     "FAIL", "go test -json event line"),
    ("title step rejects every task title",
     "known-good", workflow_edit(TASK_KIND, "          exit 1\n"),
     "FAIL", "rejected the task title"),
    ("title step dispatches a task title as another task",
     "known-good", workflow_edit(TASK_ID, '          echo "id=T-000" >> "$GITHUB_OUTPUT"\n'),
     "FAIL", "expected kind='task' id='T-060'"),
    ("title step dispatches a task title without kind=task",
     "known-good", workflow_edit(TASK_KIND, '          echo "kind=other" >> "$GITHUB_OUTPUT"\n'),
     "FAIL", "expected kind='task' id='T-060'"),
    ("failing run step between checkout and the title step (title case)",
     "title-missing", workflow_edit(TITLE_STEP_LINE, EARLIER_FAILING_STEP + TITLE_STEP_LINE),
     "FAIL", "unsupported workflow"),
    ("failing run step between checkout and the title step (decision case)",
     "decision-touches-gate", workflow_edit(TITLE_STEP_LINE, EARLIER_FAILING_STEP + TITLE_STEP_LINE),
     "FAIL", "unsupported workflow"),
    ("failing run step between checkout and the title step (known-good dispatch)",
     "known-good", workflow_edit(TITLE_STEP_LINE, EARLIER_FAILING_STEP + TITLE_STEP_LINE),
     "FAIL", "unsupported workflow"),
    ("shallow checkout before the title step",
     "title-missing", workflow_edit(FETCH_DEPTH, "          fetch-depth: 1\n"),
     "FAIL", "unsupported workflow"),
]


def run_check(gs, cases, files, env, workdir, name, case_name, alter, case=None, full=False):
    case = case or next(c for c in cases if c["name"] == case_name)
    d = workdir / str(len(list(workdir.iterdir())))
    d.mkdir()
    try:
        return gs.run_case(case, files, d, env, alter,
                           stop_at_gate=not full and case["expect"]["stage"] in gs.TASK_STAGES)
    except gs.CaseError as e:
        return "FAIL", str(e)


def symlink_patch(workdir, rel, target, old=None):
    """A patch that turns rel (holding old, or absent) into a symbolic link
    to target, made with git in a throwaway repository."""
    d = workdir / f"mkpatch-{len(list(workdir.glob('mkpatch-*')))}"
    d.mkdir()
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_AUTHOR_NAME="c", GIT_AUTHOR_EMAIL="c@invalid",
               GIT_COMMITTER_NAME="c", GIT_COMMITTER_EMAIL="c@invalid")

    def git(*args):
        return subprocess.run(["git", *args], cwd=d, env=env, check=True,
                              capture_output=True, text=True).stdout
    git("init", "-q")
    f = d / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    if old is not None:
        f.write_text(old, encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", "before")
    if old is not None:
        f.unlink()
    f.symlink_to(target)
    git("add", "-A")
    patch = workdir / f"{d.name}.patch"
    patch.write_text(git("diff", "--cached", "--binary"), encoding="utf-8")
    return patch


def snapshot(path):
    """The contents of a file, or of every file under a directory."""
    if path.is_file():
        return path.read_bytes()
    return {p.relative_to(path).as_posix(): p.read_bytes() for p in sorted(path.rglob("*")) if p.is_file()}


def symlink_checks(gs, cases, files, env, workdir):
    """Preparing a case must never follow a symbolic link: a link planted
    in the scratch copy must fail the case before anything is written, and
    a sentinel outside the scratch copy must be left as it was."""
    results = []
    good = next(c for c in cases if c["name"] == "known-good")
    outside = workdir / "outside"
    outside.mkdir()

    sentinel = outside / "passing.txt"
    sentinel.write_text("sentinel: must stay as it is\n", encoding="utf-8")
    patch = symlink_patch(workdir, "acceptance/passing.txt", sentinel,
                          old=(gs.ROOT / "acceptance/passing.txt").read_text(encoding="utf-8"))
    case = dict(good, name="symlink-passing", base=["link.patch"], ratchet=["AT-990"],
                _patch={**good["_patch"], "link.patch": patch})
    results.append(("acceptance/passing.txt is a link outside the scratch copy (ratchet)", case, None,
                    sentinel, "acceptance/passing.txt is a symbolic link"))

    sentinel_dir = outside / "selftestprint"
    sentinel_dir.mkdir()
    (sentinel_dir / "keep").write_text("sentinel: must stay as it is\n", encoding="utf-8")
    patch = symlink_patch(workdir, "internal/printer/selftestprint", sentinel_dir)
    case = dict(good, name="symlink-patch-dir", base=["link.patch"],
                _patch={**good["_patch"], "link.patch": patch})
    results.append(("the change's directory is a link outside the scratch copy (patch)", case, None,
                    sentinel_dir, "internal/printer/selftestprint is a symbolic link"))

    sentinel_wf = outside / "gate.yml"
    sentinel_wf.write_text((gs.ROOT / WORKFLOW).read_text(encoding="utf-8"), encoding="utf-8")

    def link_workflow(root):
        (root / WORKFLOW).unlink()
        (root / WORKFLOW).symlink_to(sentinel_wf)
    for name in ("title-missing", "decision-touches-gate"):
        case = next(c for c in cases if c["name"] == name)
        results.append((f"the workflow is a link outside the scratch copy ({name})", case, link_workflow,
                        sentinel_wf, f"{WORKFLOW} is a symbolic link"))

    out = []
    for label, case, alter, watched, needle in results:
        before = snapshot(watched)
        verdict, detail = run_check(gs, cases, files, env, workdir, label, case["name"], alter, case=case)
        unchanged = snapshot(watched) == before
        ok = verdict == "FAIL" and needle in detail and unchanged
        note = "" if unchanged else f"; {watched} CHANGED"
        out.append((label, ok, f"runner said {verdict}: {detail.splitlines()[0] if detail else ''}{note}"
                    + ("" if ok else f"\n  expected FAIL mentioning {needle!r}, sentinel unchanged; got:\n  {detail}")))
    return out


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
    results.append(oversized_manifest(gs, workdir, text))
    return results


def oversized_manifest(gs, workdir, text):
    """A cases.toml over the size limit must be refused with the size error,
    before it is parsed (the padding is not valid TOML, so a parse would
    report that instead) and before any scratch copy is made (mkdtemp is
    never called)."""
    label = "manifest over the size limit"
    d = workdir / "fixtures-oversized"
    shutil.copytree(gs.FIXTURES, d)
    pad = "= not toml\n" * (gs.MAX_MANIFEST_BYTES // 11 + 1)
    (d / "cases.toml").write_text(text + pad, encoding="utf-8")
    made = []

    class NoScratch:
        @staticmethod
        def mkdtemp(*a, **kw):
            made.append(a or kw)
            raise AssertionError("a scratch directory was made for an oversized manifest")
    real, gs.tempfile = gs.tempfile, NoScratch
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            status = gs.main(["gate-selftest", "--fixtures", str(d)])
    except AssertionError as e:
        return label, False, str(e)
    finally:
        gs.tempfile = real
    said = out.getvalue().strip()
    ok = status == 1 and not made and "over the size limit" in said
    return label, ok, f"runner exited {status}: {said.splitlines()[-1] if said else ''}"


def main():
    gs = load_runner()
    RUNNER.append(gs)
    env = gs.environment()
    cases = gs.load_cases(gs.FIXTURES)
    files = gs.tree_files(env)
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="gate-selftest-check-"))
    failed = 0
    try:
        for name, case_name, alter, want, needle, *mode in CHECKS:
            verdict, detail = run_check(gs, cases, files, env, workdir, name, case_name, alter,
                                        full=mode == ["FULL"])
            ok = verdict == want and needle in detail
            failed += not ok
            print(f"gate-selftest-check: {'ok' if ok else 'BROKEN'}: {name}: runner said {verdict}: "
                  f"{detail.splitlines()[0] if detail else ''}", flush=True)
            if not ok:
                print(f"  expected {want}" + (f" mentioning {needle!r}" if needle else "") + f"; got:\n  {detail}")
        for name, ok, detail in manifest_checks(gs, workdir) + symlink_checks(gs, cases, files, env, workdir):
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
