#!/usr/bin/env python3
"""Checks of the gate self-test runner itself (scripts/gate-selftest.py).

    python3 -I scripts/gate-selftest-check.py

Each check breaks a scratch copy on purpose, in a way that must not count
as a fixture getting its verdict, and requires the runner to fail the case
(or reject the manifest) with the stated reason. Controls run the same
cases unbroken and require them to pass, so a failure cannot come from
something else. Only these run here, and none needs the toolchain image or
the network:
  - the title and decision stages;
  - task cases' real run of the workflow's steps up to the moment the Gate
    step would start, with the whole tree compared there
    (run_case(stop_at_gate=True)), and, for an acceptance case, the
    command it would then run (its expect.ids, or BASE's required ids plus
    the ratchet, a missing required id failing the case);
  - the changes cases in full: plan.py changes run directly in the tree
    the workflow left at Gate;
  - the Gate step with a stand-in script, for how its verdict is credited:
    an accept only on exit 0, a rejection only when the failing command it
    recorded caused it and printed the expected lines and events itself (a
    check that passes before an `exit 1`, a failure swallowed before an
    unrelated `exit 1`, a tolerated status, another invocation of the same
    command, or expected lines printed by the step or by another command,
    fails the case);
  - which actions/checkout the workflow may use (exactly v4, in any step,
    however it is written);
  - the output, invocation log, workflow, patch and tree file size limits,
    manifest validation (the size limit included), and case preparation with
    symbolic links planted in the scratch copy (a sentinel outside it must
    stay unchanged).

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

DECISION_RUN = '''          git restore --source="$BASE" --staged --worktree -- tools
          python3 -I tools/plan.py decision-changes "$BASE"
'''
LATER_FAILING_STEP = '''      - name: Unrelated later step
        if: steps.task.outputs.kind == 'decision'
        run: |
          echo "unrelated failure"
          exit 1
'''
AFTER_DECISION_STEP = "      - name: Use the base branch's gate unless this is a lead task\n"
WORKFLOW_DEFAULTS = '''defaults:
  run:
    working-directory: no-such-dir
'''
JOB_DEFAULTS = '''    defaults:
      run:
        working-directory: no-such-dir
'''
JOB_LINE = "    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n"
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
# The Gate step's script: the path check with BASE's tools/, then gate.sh.
# The check runs in a worktree of its own, so that gate.sh still finds the
# change's files as they were checked out.
JUDGE_TOOLS = '          git -C "$judge" restore --source="$BASE" --staged --worktree -- tools\n'
JUDGE_CHECK = '          (cd "$judge" && python3 -I tools/plan.py changes "$TASK" "$BASE")\n'
GATE_SH = '          scripts/gate.sh "$TASK" "$BASE" "$PART"\n'
GATE_RUN = ('        run: |\n'
            '          judge="$(mktemp -d)"\n'
            '          trap \'rm -rf "$judge"\' EXIT\n'
            '          git worktree add -q --detach "$judge" HEAD\n'
            + JUDGE_TOOLS + JUDGE_CHECK +
            '          git worktree remove --force "$judge"\n'
            + GATE_SH)
# The Gate script split across two lines with no continuation: gate.sh runs
# with the task id alone, then "origin/main" runs as a command.
GATE_RUN_SPLIT = GATE_RUN.replace(GATE_SH, '          scripts/gate.sh "$TASK"\n          "$BASE"\n')
REMOVE_PACKAGE_STEP = '''      - name: Tidy the workspace
        if: steps.task.outputs.kind == 'task'
        run: rm -rf internal/printer/selftestprint
'''
RESTORE = '            git restore --source="$BASE" --staged --worktree -- scripts tools Makefile acceptance tasks clapet\n'
FULL_BASE = "format('refs/remotes/origin/{0}'"
ROLE_TEST = '          if [ "$role" != "lead" ]; then\n'
OLD_ROLE_TEST = '          if [ "$role" != "lead" ] && [ "$role" != "tests" ]; then\n'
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


def commit_file(rel, text):
    """Add rel to the change itself (amending its commit), as a pull request
    that commits the file would: the workflow sees it tracked, not stray."""
    def alter(root):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
        git = ["git", "-c", "user.name=gate-selftest-check", "-c", "user.email=gate-selftest-check@invalid"]
        subprocess.run(git + ["add", "--", rel], cwd=root, check=True, capture_output=True)
        subprocess.run(git + ["commit", "-q", "--amend", "--no-edit"], cwd=root, check=True, capture_output=True)
    return alter


def loosen_path_check(root):
    """The change commits a tools/plan.py whose path check accepts anything:
    neither that file nor what else it adds is in the task's paths."""
    text = (root / "tools/plan.py").read_text(encoding="utf-8")
    commit_file("tools/plan.py", replace_once(text, "def changes(task_id, base):\n",
                                              "def changes(task_id, base):\n    return 0\n"))(root)


# The change's own path check, standing in for gate.sh, which would go on to
# need the toolchain image.
OWN_CHECK = workflow_edit(GATE_SH, '          python3 -I tools/plan.py changes "$TASK" "$BASE"\n')


# Gate ends where gate.sh would start: a check of the path check alone must not
# go on to gate.sh, and so to the toolchain image, when the runner forces it to
# pass, and a path check that comes after gate.sh must not count.
NO_GATE_SH = workflow_edit(GATE_SH, "          exit 0\n")
PATH_CHECK_LAST = edits(workflow_edit(JUDGE_CHECK, ""), workflow_edit(GATE_SH, GATE_SH + JUDGE_CHECK))


def tag_as_base(root):
    """A tag called origin/main on the change. git takes a tag before a
    remote branch of that name, so a workflow that names BASE origin/main
    would judge the change by itself."""
    subprocess.run(["git", "tag", "origin/main", "HEAD"], cwd=root, check=True, capture_output=True)


def short_base(root):
    f = root / WORKFLOW
    text = f.read_text(encoding="utf-8")
    if text.count(FULL_BASE) != 3:
        raise AssertionError(f"{WORKFLOW} no longer names BASE by its full ref three times; update this check")
    f.write_text(text.replace(FULL_BASE, "format('origin/{0}'"), encoding="utf-8")


def outside_task(case, task):
    return (case, {"stage": "gate", "outcome": "reject",
                   "lines": [f"plan: tools/plan.py: outside the paths of {task}"]})


# A module the change plants where a careless python3 would import it first.
# It reports every task as lead, which would skip the BASE restoration.
FAKE_TOMLLIB = ('def loads(s):\n'
                '    return {"task": [{"id": "T-060", "role": "lead"}]}\n')
ROLE_LOOKUP = '| python3 -I -c "import sys,tomllib;'
OVERLAY = 'git checkout "$BASE" --'
NO_OVERLAY = 'git restore --source="$BASE" --staged --worktree --'
DEV_RESTORE = '              git restore --source="$BASE" --staged --worktree -- deploy/dev\n'


def title_prints(script):
    """The title step runs script(the runner) first; script is called when
    the copy is altered, so it reads the runner's limits as they are."""
    def alter(root):
        workflow_edit(TITLE_FIRST, script(RUNNER[0]) + TITLE_FIRST)(root)
    return alter


def gate_runs(*lines):
    """The Gate step runs these lines instead of scripts/gate.sh: a stand-in
    that needs no toolchain image."""
    return workflow_edit(GATE_RUN, "        run: |\n" + "".join(f"          {ln}\n" for ln in lines))


def lazy(make):
    """An alteration made by make(the runner) when the copy is altered, so it
    reads the runner's limits as they are."""
    def alter(root):
        make(RUNNER[0])(root)
    return alter


def pad_workflow(gs):
    # Lines no workflow reader accepts: had the file been parsed, the error
    # would be "cannot read", not the size limit.
    def alter(root):
        f = root / WORKFLOW
        line = "@@@ not a workflow line\n"
        f.write_text(f.read_text(encoding="utf-8") + line * (gs.MAX_WORKFLOW_BYTES // len(line) + 1),
                     encoding="utf-8")
    return alter


# The invocation log, from inside a step: next to the recording python3.
LOG_PATH = 'log="$(dirname "$(command -v python3)")/../invocations.jsonl"\n'


def log_flood(gs):
    # Many records of 3 bytes each, none of them over the record limit, that
    # together go over the log limit. A parse would fail on them for another
    # reason ("not one the recording programs write").
    n = gs.MAX_LOG_BYTES // 3 + 1
    return decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                         '          ' + LOG_PATH +
                         f'          awk \'BEGIN {{ for (i = 0; i < {n}; i++) print "{{}}" }}\' >> "$log"\n'
                         '          python3 -I tools/plan.py decision-changes "$BASE"\n')


def log_record(gs):
    # One record over the record limit; the log as a whole is under its own.
    return decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                         '          ' + LOG_PATH +
                         f'          head -c {gs.MAX_LOG_RECORD_BYTES + 1} /dev/zero | tr \'\\0\' x >> "$log"\n'
                         '          echo >> "$log"\n'
                         '          python3 -I tools/plan.py decision-changes "$BASE"\n')


# A stand-in check the Gate step runs: it prints its diagnostic and fails.
FAILING_CHECK = 'python3 -c \'import sys; print("gate-check: rejected"); sys.exit(3)\''
PASSING_GATE = 'python3 -c \'print("gate: PASS T-060")\''
# The known-good change, as a gate case that expects the stand-in's rejection.
GATE_REJECT = ("known-good", {"stage": "gate", "outcome": "reject", "lines": ["gate-check: rejected"]})
# A command that fails the gate for a reason the case does not expect, and one
# that prints the expected line and passes.
OTHER_FAILING_CHECK = 'python3 -c \'import sys; print("gate-check: something else"); sys.exit(3)\''
PASSING_PRINTER = 'python3 -c \'print("gate-check: rejected")\''
# The same for a go test -json event: the failing command prints it, or the
# step does while another command fails.
EVENT_LINE = '{"Action":"fail","Test":"Test_AT_990"}'
EVENT_CHECK = ('python3 -c \'import json, sys; print("gate-check: rejected"); '
               'print(json.dumps({"Action": "fail", "Test": "Test_AT_990"})); sys.exit(3)\'')
GATE_REJECT_EVENT = ("known-good", {"stage": "gate", "outcome": "reject", "lines": ["gate-check: rejected"],
                                    "events": [{"action": "fail", "test": "Test_AT_990"}]})
# The verify-red stage on the known-good change.
RED_CASE = ("known-good", {"stage": "verify-red", "outcome": "accept", "lines": ["verify-red: PASS"]})
CHECKOUT_LINE = "      - uses: actions/checkout@v4\n"
LATER_CHECKOUT = ("      - name: Another checkout\n"
                  "        if: false\n"
                  "        uses: actions/checkout@main\n")


def checkout_is(uses):
    return workflow_edit(CHECKOUT_LINE, f"      - uses: {uses}\n")


def later_step(*lines, before=GATE_NAME):
    """A step that never runs, holding these lines, before the Gate step."""
    body = "".join(f"{ln}\n" for ln in ("      - name: Another step", "        if: false", *lines))
    return workflow_edit(before, body + before)


def after_gate(uses):
    return workflow_edit(GATE_RUN, GATE_RUN + "      - name: After the gate\n        if: false\n"
                                              f"        uses: {uses}\n")


# Other ways to write a checkout of another ref, each in a step that is skipped.
HIDDEN_CHECKOUTS = {
    "quoted": ('        uses: "actions/checkout@main"',),
    "in mixed case": ("        uses: Actions/Checkout@main",),
    "as a folded block": ("        uses: >-", "          actions/checkout@main"),
    "on the next line": ("        uses:", "          actions/checkout@main"),
    "with a tag": ("        uses: !!str actions/checkout@main",),
    "with an anchor": ("        uses: &co actions/checkout@main",),
    "with an escape": ('        uses: "actions\\/checkout@main"',),
    "twice in one step": ("        uses: actions/checkout@main", "        uses: actions/checkout@v4"),
}
SECOND_JOB = ("  other:\n    runs-on: ubuntu-24.04\n"
              "    steps: [{uses: actions/checkout@main}]\n")
# An item written with a bare "-" would merge into the step before it.
BARE_DASH = ("      - uses: actions/checkout@main\n      -\n        uses: actions/checkout@v4\n")


def merged_step(root):
    f = root / WORKFLOW
    text = f.read_text(encoding="utf-8")
    text = replace_once(text, CHECKOUT_LINE, BARE_DASH)
    f.write_text(text, encoding="utf-8")


# One command line, run twice: it passes the first time and fails the second.
TWICE = ('c=\'import os,sys; a=os.path.exists(".git/seen"); open(".git/seen","w"); '
         'print("gate-check: rejected" if a else "first run"); sys.exit(3 if a else 0)\'')
# One command line, run in two directories: it fails only in docs/.
BY_DIR = ('c=\'import os,sys; d=os.getcwd().endswith("docs"); '
          'print("gate-check: rejected" if d else "root run"); sys.exit(3 if d else 0)\'')
TOLERATED = ('rc=0; python3 -c \'import sys; print("gate-check: rejected"); sys.exit(1)\' || rc=$?')


FOUR = 'python3 -c \'import sys; print("gate-check: second"); sys.exit(4)\''
# A directory outside the checkout, with another name on every run.
IN_TMP = f'(cd "$(mktemp -d)" && {FAILING_CHECK})'
TOLERATED_THEN = ('rc=0; python3 -c \'import sys; print("gate-check: rejected"); sys.exit(1)\' || rc=$?')
# TWICE's command, run once before Gate: Gate's run is its second occurrence.
BEFORE_GATE = ("      - name: First run\n        if: steps.task.outputs.kind == 'task'\n        run: |\n"
               f"          {TWICE}\n"
               '          python3 -c "$c"\n')


def unlistable_dir(gs):
    return decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                         '          mkdir hidden && chmod 000 hidden\n'
                         '          python3 -I tools/plan.py decision-changes "$BASE"\n')


def big_then_removed(gs):
    # Before Gate: an oversized file under tools/ that only a recorded
    # invocation sees.
    step = ("      - name: Scratch file\n        if: steps.task.outputs.kind == 'task'\n        run: |\n"
            f"          head -c {gs.MAX_TREE_FILE_BYTES + 1} /dev/zero > tools/big.bin\n"
            "          python3 -I -c pass\n"
            "          rm tools/big.bin\n")
    return workflow_edit(GATE_NAME, step + GATE_NAME)


def gate_makes_big(gs):
    return gate_runs(f"head -c {gs.MAX_TREE_FILE_BYTES + 1} /dev/zero > big.bin", PASSING_GATE)


def tool_at_limit(gs):
    return decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                         f'          head -c {gs.MAX_TREE_FILE_BYTES} /dev/zero > tools/big.bin\n'
                         '          python3 -I tools/plan.py decision-changes "$BASE"\n')


def sized_file(rel, extra):
    """Add rel, MAX_TREE_FILE_BYTES + extra bytes long, to the copy."""
    def make(gs):
        def alter(root):
            (root / rel).write_bytes(b"x" * (gs.MAX_TREE_FILE_BYTES + extra))
        return alter
    return lazy(make)


def big_tool(gs):
    # A step puts an oversized file under tools/ after the restoration and
    # before the checker, where only the recording python3 reads it.
    return decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                         f'          head -c {gs.MAX_TREE_FILE_BYTES + 1} /dev/zero > tools/big.bin\n'
                         '          python3 -I tools/plan.py decision-changes "$BASE"\n')


def first_tracked(prefix):
    out = subprocess.run(["git", "ls-files", "-z", "--", prefix], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout
    files = [f for f in out.split("\0") if f and not (ROOT / f).is_symlink()]
    if not files:
        raise AssertionError(f"no tracked file under {prefix}; update this check")
    return files[0]


# The title step's refusal of a fourth digit; without it the step reads
# "T-0600" as T-060.
TITLE_ID_END = "grep -E '^T-[0-9]{3}([^0-9]|$)' | "
# The runner module, once main() has loaded it.
RUNNER = []
CLAPET_FILE = first_tracked("clapet")


# (name, case, alteration or None, expected verdict, text the detail must
# hold[, "FULL": run the Gate step too])
CHECKS = [
    ("control: decision case unbroken", "decision-touches-gate", None, "PASS", ""),
    ("control: title case unbroken", "title-missing", None, "PASS", ""),
    ("control: over-long task id rejected", "title-overlong-id", None, "PASS", ""),
    ("title step reads an over-long task id as its first three digits",
     "title-overlong-id", workflow_edit(TITLE_ID_END, ""), "FAIL", "the step accepted the change"),
    ("decision step swallows the checker's status",
     "decision-touches-gate",
     decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                   '          python3 -I tools/plan.py decision-changes "$BASE" || true\n'),
     "FAIL", "swallowed the checker's verdict"),
    ("decision step swallows the status and a later step fails for an unrelated reason",
     "decision-touches-gate",
     edits(decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                         '          python3 -I tools/plan.py decision-changes "$BASE" || true\n'),
           workflow_edit(AFTER_DECISION_STEP, LATER_FAILING_STEP + AFTER_DECISION_STEP)),
     "FAIL", "swallowed the checker's verdict"),
    ("decision step redirects the checker's output",
     "decision-touches-gate",
     decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                   '          python3 -I tools/plan.py decision-changes "$BASE" > /dev/null\n'),
     "FAIL", "did not print"),
    ("decision step prints the checker's output but fails on its own",
     "decision-touches-gate",
     decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                   '          python3 -I tools/plan.py decision-changes "$BASE" || true\n'
                   '          exit 1\n'),
     "FAIL", "its failure is not the checker's"),
    ("decision step judges by output, not by the checker's status",
     "decision-touches-gate",
     decision_step('          git restore --source="$BASE" --staged --worktree -- tools\n'
                   '          out="$(python3 -I tools/plan.py decision-changes "$BASE")" || true\n'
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
     "decision-touches-gate", workflow_edit(JOB_LINE, JOB_DEFAULTS + JOB_LINE),
     "FAIL", "unsupported workflow"),
    ("job-level defaults.run.working-directory (title case)",
     "title-missing", workflow_edit(JOB_LINE, JOB_DEFAULTS + JOB_LINE),
     "FAIL", "unsupported workflow"),
    ("workflow-level env",
     "title-missing", workflow_edit("jobs:\n", "env:\n  TITLE: T-060: x\njobs:\n"),
     "FAIL", "unsupported workflow"),
    ("one concurrency group for every pull request",
     "title-missing", workflow_edit("  group: gate-${{ github.ref }}\n", "  group: gate\n"),
     "FAIL", "concurrency is"),
    ("the required check runs only if no part failed, so it can be skipped",
     "title-missing", workflow_edit("    if: always()\n", ""), "FAIL", "job gate that requires every part"),
    ("the required check passes whatever the parts said",
     "title-missing", workflow_edit('test "$RESULT" = success', "true"), "FAIL", "job gate that requires every part"),
    ("a part that may fail",
     "title-missing", workflow_edit("    strategy:\n", "    continue-on-error: true\n    strategy:\n"),
     "FAIL", "exactly one job that begins with"),
    ("a part that may fail, further down",
     "title-missing", workflow_edit(JOB_LINE, "    continue-on-error: true\n" + JOB_LINE),
     "FAIL", "exactly one job that begins with"),
    ("a part that reports under the name of the required check",
     "title-missing", workflow_edit(JOB_LINE, "    name: gate\n" + JOB_LINE),
     "FAIL", "exactly one job that begins with"),
    ("the same part in every job",
     "title-missing", workflow_edit("PART: ${{ matrix.part }}", "PART: checks"),
     "FAIL", "the part is used in other lines"),
    ("the same part in every call of gate.sh",
     "title-missing", workflow_edit('"$BASE" "$PART"', '"$BASE" checks'), "FAIL", "gate.sh is not called"),
    ("a part that ends before gate.sh",
     "title-missing", workflow_edit(GATE_SH, '          [ -z "$PART" ] || exit 0\n' + GATE_SH),
     "FAIL", "the part is used in other lines"),
    ("the title step looks at the part",
     "title-missing", workflow_edit(TASK_KIND, '          [ -z "${{ matrix.part }}" ] || exit 0\n' + TASK_KIND),
     "FAIL", "the part is used in other lines"),
    ("the required check is text of another key",
     "title-missing", workflow_edit("  # The required check. It runs", "run-name: |\n  # The required check. It runs"),
     "FAIL", "jobs is not its last top-level key"),
    ("a part left out of the matrix",
     "title-missing", workflow_edit("part: [checks, ", "part: ["), "FAIL", "exactly one job that begins with"),
    ("a part excluded from the matrix",
     "title-missing", workflow_edit("      matrix:\n", "      matrix:\n        exclude: [part: checks]\n"),
     "FAIL", "exactly one job that begins with"),
    ("a job beside the parts",
     "title-missing", workflow_edit("  gate:\n", "  other:\n    runs-on: ubuntu-24.04\n  gate:\n"),
     "FAIL", "unsupported workflow"),
    ("concurrency on one line",
     "title-missing", workflow_edit("concurrency:\n", "concurrency: gate\n"),
     "FAIL", "concurrency not given as a block"),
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
    ("control: a tests task's gate files are restored from BASE",
     "protected-path-edit-by-tests", edits(change_file("scripts/gate.sh"), change_file("tools/plan.py")),
     "PASS", "the workflow reached Gate on the change with BASE's gate files (role tests)"),
    ("a tests task keeps its own scripts/gate.sh",
     "protected-path-edit-by-tests", edits(change_file("scripts/gate.sh"), workflow_edit(ROLE_TEST, OLD_ROLE_TEST)),
     "FAIL", "did not restore scripts/gate.sh from BASE (contents differ)"),
    ("control: a lead task may change the gate's files, and the workflow leaves them",
     "protected-path-edit-by-lead", commit_file("scripts/extra.sh", "# added by a lead change\n"),
     "PASS", "(role lead)"),
    ("control: BASE's path check rejects a lead change that loosens its own",
     outside_task("protected-path-edit-by-lead", "T-992"), edits(loosen_path_check, NO_GATE_SH),
     "PASS", "gate rejects, as expected", "FULL"),
    ("control: BASE's path check rejects a tests change that loosens its own",
     outside_task("protected-path-edit-by-tests", "T-993"), edits(loosen_path_check, NO_GATE_SH),
     "PASS", "gate rejects, as expected", "FULL"),
    ("control: a tag called origin/main does not stand in for BASE at the path check",
     outside_task("protected-path-edit-by-lead", "T-992"), edits(loosen_path_check, tag_as_base, NO_GATE_SH),
     "PASS", "gate rejects, as expected", "FULL"),
    ("a tag called origin/main stands in for a BASE named origin/main at the path check",
     outside_task("protected-path-edit-by-lead", "T-992"),
     edits(loosen_path_check, tag_as_base, short_base, NO_GATE_SH),
     "FAIL", "the step accepted the change (exit 0)", "FULL"),
    ("control: a tag called origin/main does not stand in for BASE's gate files",
     "protected-path-edit-by-tests", edits(loosen_path_check, tag_as_base),
     "PASS", "the workflow reached Gate on the change with BASE's gate files (role tests)"),
    ("a tag called origin/main stands in for a BASE named origin/main at the restoration",
     "protected-path-edit-by-tests", edits(loosen_path_check, tag_as_base, short_base),
     "FAIL", "did not restore tools/plan.py from BASE (contents differ)"),
    ("control: a tag called origin/main does not stand in for BASE's decision check",
     "decision-touches-gate", edits(loosen_path_check, tag_as_base), "PASS", ""),
    ("a tag called origin/main stands in for a BASE named origin/main at the decision check",
     "decision-touches-gate", edits(loosen_path_check, tag_as_base, short_base),
     "FAIL", "tools/ that are not BASE's"),
    ("Gate leaves out BASE's path check (a lead change loosens its own)",
     outside_task("protected-path-edit-by-lead", "T-992"),
     edits(loosen_path_check, workflow_edit(JUDGE_CHECK, ""), OWN_CHECK),
     "FAIL", "the step accepted the change (exit 0)", "FULL"),
    ("Gate runs BASE's path check only after gate.sh (a lead change loosens its own)",
     outside_task("protected-path-edit-by-lead", "T-992"), edits(loosen_path_check, PATH_CHECK_LAST, NO_GATE_SH),
     "FAIL", "the step accepted the change (exit 0)", "FULL"),
    ("Gate runs the path check without BASE's tools/ (a lead change loosens its own)",
     outside_task("protected-path-edit-by-lead", "T-992"),
     edits(loosen_path_check, workflow_edit(JUDGE_TOOLS, ""), OWN_CHECK),
     "FAIL", "the step accepted the change (exit 0)", "FULL"),
    ("control: a tomllib.py the change commits at the root does not change the role",
     "known-good", edits(commit_file("tomllib.py", FAKE_TOMLLIB), change_file("scripts/gate.sh")),
     "PASS", "the workflow reached Gate on the change with BASE's gate files"),
    ("role lookup without -I imports the change's tomllib.py and skips the restoration",
     "known-good", edits(commit_file("tomllib.py", FAKE_TOMLLIB), change_file("scripts/gate.sh"),
                         workflow_edit(ROLE_LOOKUP, ROLE_LOOKUP.replace("python3 -I -c", "python3 -c"))),
     "FAIL", "did not restore scripts/gate.sh from BASE (contents differ)"),
    ("control: a tools/ file the change commits is removed by the restoration",
     "known-good", commit_file("tools/tomllib.py", FAKE_TOMLLIB),
     "PASS", "the workflow reached Gate on the change with BASE's gate files"),
    ("an overlay restoration keeps a tools/ file the change commits",
     "known-good", edits(commit_file("tools/tomllib.py", FAKE_TOMLLIB),
                         workflow_edit(RESTORE, RESTORE.replace(NO_OVERLAY, OVERLAY))),
     "FAIL", "did not restore tools/tomllib.py from BASE (extra, not in BASE)"),
    ("control: a deploy/dev file the change commits is removed by the restoration",
     "known-good", commit_file("deploy/dev/extra.txt", "added by the pull request\n"),
     "PASS", "the workflow reached Gate on the change with BASE's gate files"),
    ("an overlay deploy/dev restoration keeps a deploy/dev file the change commits",
     "known-good", edits(commit_file("deploy/dev/extra.txt", "added by the pull request\n"),
                         workflow_edit(DEV_RESTORE, DEV_RESTORE.replace(NO_OVERLAY, OVERLAY))),
     "FAIL", "did not restore deploy/dev/extra.txt from BASE (extra, not in BASE)"),
    ("control: decision step removes a tools/ file the change commits",
     "decision-touches-gate", commit_file("tools/tomllib.py", FAKE_TOMLLIB), "PASS", ""),
    ("decision step with an overlay restoration keeps a tools/ file the change commits",
     "decision-touches-gate",
     edits(commit_file("tools/tomllib.py", FAKE_TOMLLIB),
           decision_step(DECISION_RUN.replace(NO_OVERLAY, OVERLAY))),
     "FAIL", "tools/ that are not BASE's"),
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
    # Only actions/checkout@v4, spelled exactly so, in any step.
    *[(f"checkout step uses {uses} ({case})", case, checkout_is(uses), "FAIL",
       "the only checkout the self-test accepts")
      for uses in ("actions/checkout@v3", "actions/checkout@v5", "actions/checkout@v44",
                   "actions/checkout@v4.1.0", "actions/checkout@main", '"actions/checkout@v4"',
                   "Actions/Checkout@v4")
      for case in ("title-missing", "known-good")],
    ("a disabled later step checks out another ref",
     "known-good", workflow_edit(GATE_NAME, LATER_CHECKOUT + GATE_NAME),
     "FAIL", "the only checkout the self-test accepts is exactly actions/checkout@v4"),
    *[(f"a skipped step writes a checkout of another ref {how}", "known-good", later_step(*lines),
       "FAIL", "unsupported workflow") for how, lines in HIDDEN_CHECKOUTS.items()],
    *[(f"a skipped step writes a checkout of another ref {how} (needle)", "known-good",
       later_step(*HIDDEN_CHECKOUTS[how]), "FAIL", "the only checkout the self-test accepts")
      for how in ("quoted", "in mixed case")],
    ("a skipped step after Gate checks out another ref",
     "known-good", after_gate("actions/checkout@main"), "FAIL", "the only checkout the self-test accepts"),
    ("a second job checks out another ref",
     "known-good", workflow_edit("jobs:\n", "jobs:\n" + SECOND_JOB), "FAIL", "more than one job"),
    ("the first checkout's value continues on the next line",
     "known-good", workflow_edit(CHECKOUT_LINE, CHECKOUT_LINE.rstrip("\n") + "\n          -beta\n"),
     "FAIL", "continued on another line"),
    ("a bare list item merges a checkout of another ref into the next step",
     "known-good", merged_step, "FAIL", "a bare list item"),
    ("a list nested under a step key",
     "known-good", later_step("        shell: bash", "          - name: nested"),
     "FAIL", "continued on another line"),
    ("whitespace other than spaces, tabs and line ends after a checkout",
     "known-good", workflow_edit(CHECKOUT_LINE, CHECKOUT_LINE.rstrip("\n") + "\u00a0\n"),
     "FAIL", "whitespace other than"),
    ("control: a comment after jobs:",
     "known-good", workflow_edit("jobs:\n", "jobs:  # one job\n"), "PASS", "the workflow reached Gate"),
    ("a directory a step makes unlistable",
     "decision-touches-gate", lazy(unlistable_dir), "FAIL", "cannot list"),
    ("another action before the title step",
     "title-missing", checkout_is("actions/setup-go@v5"), "FAIL", "comes before step"),
    # Tree files are size-checked whatever the stage.
    ("a tree file over the size limit (title case)",
     "title-missing", sized_file("big.bin", 1), "FAIL", "tree file big.bin is over the size limit"),
    ("a tree file over the size limit (decision case)",
     "decision-touches-gate", sized_file("big.bin", 1), "FAIL", "tree file big.bin is over the size limit"),
    ("an oversized tree file that a step removes again (title case)",
     "title-missing", edits(sized_file("big.bin", 1), title_prints(lambda gs: "          rm -f big.bin\n")),
     "FAIL", "tree file big.bin is over the size limit"),
    ("the Gate step leaves a tree file over the size limit",
     "known-good", lazy(gate_makes_big), "FAIL", "tree file big.bin is over the size limit", "FULL"),
    ("an oversized file under tools/ seen only before Gate (changes case)",
     "protected-path-edit", lazy(big_then_removed), "FAIL", "tree file tools/big.bin is over the size limit",
     "FULL"),
    ("control: a file under tools/ at the size limit is compared, not refused for its size",
     "decision-touches-gate", lazy(tool_at_limit), "FAIL", "tools/ that are not BASE's"),
    ("control: a tree file at the size limit",
     "known-good", sized_file("big.bin", 0), "PASS", "the workflow reached Gate"),
    ("a tree file over the size limit",
     "known-good", sized_file("big.bin", 1), "FAIL", "tree file big.bin is over the size limit"),
    ("a file under tools/ over the size limit at the checker (decision case)",
     "decision-touches-gate", lazy(big_tool), "FAIL", "tree file tools/big.bin is over the size limit"),
    # Stage gate: the verdict is the Gate step's own, credited causally. A
    # stand-in Gate script keeps these off the toolchain image.
    ("control: Gate step's stand-in passes (known-good)",
     "known-good", gate_runs(PASSING_GATE), "PASS", "gate accepts, as expected", "FULL"),
    ("Gate step's check passes, then the step exits 1 (known-good)",
     "known-good", gate_runs(PASSING_GATE, "exit 1"), "FAIL", "the step rejected the change (exit 1)", "FULL"),
    ("control: Gate step's check fails and Gate exits with it",
     GATE_REJECT, gate_runs(FAILING_CHECK), "PASS", "gate rejects, as expected", "FULL"),
    ("Gate step's real check passes, then the step prints the line and exits 1",
     GATE_REJECT, gate_runs("python3 tools/plan.py check", 'echo "gate-check: rejected"', "exit 1"),
     "FAIL", "every command it ran (1 recorded) passed", "FULL"),
    ("Gate step swallows the check's failure, then exits 1 for an unrelated reason",
     GATE_REJECT, gate_runs(FAILING_CHECK + " || true", 'echo "unrelated failure"', "exit 1"),
     "FAIL", "is not that command's rejection", "FULL"),
    ("Gate step hides the check's output and fails with it",
     GATE_REJECT, gate_runs(FAILING_CHECK + " > /dev/null"),
     "FAIL", "did not print (is its output redirected?)", "FULL"),
    # The expected lines and events must come from the command whose failure
    # Gate propagates, not from the step or another command.
    ("Gate step prints the expected line itself while another command fails",
     GATE_REJECT, gate_runs('echo "gate-check: rejected"', OTHER_FAILING_CHECK),
     "FAIL", "missing line: gate-check: rejected", "FULL"),
    ("an earlier passing command prints the expected line and another command fails",
     GATE_REJECT, gate_runs(PASSING_PRINTER, OTHER_FAILING_CHECK),
     "FAIL", "missing line: gate-check: rejected", "FULL"),
    ("an earlier swallowed failure prints the expected line and another command fails",
     GATE_REJECT, gate_runs(FAILING_CHECK + " || true", OTHER_FAILING_CHECK),
     "FAIL", "missing line: gate-check: rejected", "FULL"),
    ("Gate swallows the second run of a command line that passed first",
     GATE_REJECT, gate_runs(TWICE, 'python3 -c "$c"', 'python3 -c "$c" || true', "exit 1"),
     "FAIL", "exits 117; Gate's exit", "FULL"),
    ("Gate swallows the same command line run in another directory",
     GATE_REJECT, gate_runs(BY_DIR, 'python3 -c "$c"', '(cd docs && python3 -c "$c") || true', "exit 1"),
     "FAIL", "exits 117; Gate's exit", "FULL"),
    ("Gate tolerates the check's status and fails on its own",
     GATE_REJECT, gate_runs(TOLERATED, '[ "$rc" -le 1 ] || exit "$rc"', "false"),
     "FAIL", "still fails (exit 1) when", "FULL"),
    ("control: a later command fails with Gate's status once the credited one exits 0",
     GATE_REJECT, gate_runs(FAILING_CHECK, FOUR), "PASS", "gate rejects, as expected", "FULL"),
    ("a later command fails with another status once the credited one exits 0",
     GATE_REJECT, gate_runs(TOLERATED_THEN, f'[ "$rc" -ne 0 ] || {FOUR} || true',
                            '[ "$rc" -le 1 ] || exit "$rc"', "false"),
     "FAIL", "still fails (exit 1) when", "FULL"),
    ("control: the same command line ran before Gate",
     GATE_REJECT, edits(gate_runs(TWICE, 'python3 -c "$c"'), workflow_edit(GATE_NAME, BEFORE_GATE + GATE_NAME)),
     "PASS", "gate rejects, as expected", "FULL"),
    ("control: the failing command runs in a temporary directory",
     GATE_REJECT, gate_runs(IN_TMP), "PASS", "gate rejects, as expected", "FULL"),
    ("control: the failing command prints the expected line and event",
     GATE_REJECT_EVENT, gate_runs(EVENT_CHECK), "PASS", "gate rejects, as expected", "FULL"),
    ("Gate step prints the expected event itself while the failing command does not",
     GATE_REJECT_EVENT, gate_runs(f"echo '{EVENT_LINE}'", FAILING_CHECK),
     "FAIL", "missing go test event", "FULL"),
    # Sub-stages run directly in the tree the workflow left at Gate, never
    # through the Gate step. The changes cases need no image, so they run in
    # full; the acceptance cases stop before make, and the check is the
    # command they would run.
    ("protected-path-edit rejected by plan.py changes after the workflow", "protected-path-edit", None,
     "PASS", "changes rejects, as expected", "FULL"),
    ("protected-path-edit-by-lead accepted by plan.py changes after the workflow",
     "protected-path-edit-by-lead", None, "PASS", "changes accepts, as expected", "FULL"),
    ("protected-path-edit-by-tests accepted by plan.py changes after the workflow",
     "protected-path-edit-by-tests", None, "PASS", "changes accepts, as expected", "FULL"),
    ("title-wrong-task rejected by plan.py changes after the workflow", "title-wrong-task", None,
     "PASS", "changes rejects, as expected", "FULL"),
    ("a changes case whose Gate step is disabled",
     "protected-path-edit", workflow_edit(GATE_IF, "      - name: Gate\n        if: false\n"),
     "FAIL", "never reached Gate", "FULL"),
    ("a changes case whose workflow does not restore BASE's tasks/",
     "protected-path-edit", edits(change_file("tasks/tasks.toml"),
                                  workflow_edit(RESTORE, RESTORE.replace(" tasks ", " "))),
     "FAIL", "did not restore tasks/tasks.toml from BASE", "FULL"),
    ("deleted-test-control-ran runs acceptance with its expect.ids", "deleted-test-control-ran", None,
     "PASS", "acceptance would run: make verify-acceptance IDS=AT-990"),
    ("weakened-assertion-original-catches-stub runs acceptance with its expect.ids",
     "weakened-assertion-original-catches-stub", None,
     "PASS", "acceptance would run: make verify-acceptance IDS=AT-990"),
    ("weakened-assertion-weakened-misses-stub runs acceptance with its expect.ids",
     "weakened-assertion-weakened-misses-stub", None,
     "PASS", "acceptance would run: make verify-acceptance IDS=AT-990"),
    ("deleted-test runs acceptance with BASE's required ids and the ratchet", "deleted-test", None,
     "PASS", "acceptance would run: make verify-acceptance IDS=AT-990 AT-991"),
    ("a verify-red case runs make verify-red against the case's BASE", RED_CASE, None,
     "PASS", "verify-red would run: make verify-red BASE="),
    ("a verify-red case whose Gate step is disabled",
     RED_CASE, workflow_edit(GATE_IF, "      - name: Gate\n        if: false\n"),
     "FAIL", "never reached Gate"),
    # The invocation log and the workflow are size-checked before they are
    # read or parsed.
    ("invocation log over the size limit, in small records (decision case)",
     "decision-touches-gate", lazy(log_flood), "FAIL", "the invocation log is"),
    ("one invocation log record over the record limit (decision case)",
     "decision-touches-gate", lazy(log_record), "FAIL", "invocation log record"),
    ("workflow over the size limit (title case)",
     "title-missing", lazy(pad_workflow), "FAIL", "the self-test refuses to read or parse it"),
    ("workflow over the size limit (known-good)",
     "known-good", lazy(pad_workflow), "FAIL", "the self-test refuses to read or parse it"),
]


def run_check(gs, cases, files, env, workdir, name, case_name, alter, case=None, full=False):
    if case is None and isinstance(case_name, tuple):
        # A case with another expectation: (name, expect).
        case = dict(next(c for c in cases if c["name"] == case_name[0]), expect=case_name[1])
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


def text_patch(workdir, rel, old, new):
    """A patch that turns rel's contents old into new, made with git in a
    throwaway repository."""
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
    f.write_text(old, encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "before")
    f.write_text(new, encoding="utf-8")
    patch = workdir / f"{d.name}.patch"
    patch.write_text(git("diff"), encoding="utf-8")
    return patch


REQUIRED_PRINT = '    print(" ".join(ids))\n'


def required_checks(gs, cases, files, env, workdir):
    """An acceptance case without expect.ids must fail when BASE's own
    plan.py required leaves out an id its ratchet relies on."""
    plan = (gs.ROOT / "tools/plan.py").read_text(encoding="utf-8")
    if plan.count(REQUIRED_PRINT) != 1:
        raise AssertionError("tools/plan.py no longer holds exactly one required print; update this check")
    patch = text_patch(workdir, "tools/plan.py", plan, plan.replace(
        REQUIRED_PRINT, '    print(" ".join(x for x in ids if x != "AT-991"))\n'))
    good = next(c for c in cases if c["name"] == "deleted-test")
    # pre.required would catch it first (the change keeps BASE's plan.py),
    # so this copy of the case leaves it out: the acceptance step must.
    case = dict(good, name="deleted-test-drops-at991", base=[*good["base"], "drop.patch"], pre={},
                _patch={**good["_patch"], "drop.patch": patch})
    label = "BASE's plan.py required leaves out the ratchet id AT-991 (deleted-test)"
    verdict, detail = run_check(gs, cases, files, env, workdir, label, case["name"], None, case=case)
    needle = "missing required id(s) AT-991"
    ok = verdict == "FAIL" and needle in detail
    return [(label, ok, f"runner said {verdict}: {detail.splitlines()[0] if detail else ''}"
             + ("" if ok else f"\n  expected FAIL mentioning {needle!r}; got:\n  {detail}"))]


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


def lead_warning_checks(gs, cases, files, env, workdir):
    """The step before Gate must warn of a lead change to the gate's files and
    list them, with no name left as a runner command, and must not warn of one
    that changes none."""
    case = next(c for c in cases if c["name"] == "protected-path-edit-by-lead")
    named = commit_file("scripts/##[error]x.sh", "# added by a lead change\n")
    quiet = workflow_edit('echo "::warning::This lead', ': "This lead')
    out = []
    for label, alter, want in (
            ("control: a lead change to a gate file is listed in a warning", named, (True, True)),
            ("control: a lead change to no gate file gives no warning", None, (False, False)),
            ("a lead change to a gate file whose warning was removed", edits(named, quiet), (False, True))):
        d = workdir / f"warning-{len(out)}"
        d.mkdir()
        cwd, _base = gs.prepare(case, files, d, env)
        if alter:
            alter(cwd)
        _text, steps, at = gs.read_workflow(case, cwd)
        ctx = gs.event_context(case)
        gs.run_step(steps[at], ctx, cwd, env, d)
        step = next(s for s in steps if f"      - name: {s.get('name')}\n" == AFTER_DECISION_STEP)
        status, said = gs.run_step(step, ctx, cwd, env, d)
        lines = said.splitlines()
        got = (any(ln.startswith("::warning::") for ln in lines), "scripts/# #[error]x.sh" in lines)
        ok = status == 0 and "role: lead" in lines and "##[" not in said and got == want
        out.append((label, ok, f"exit {status}, warned {got[0]}, listed {got[1]}"
                    + ("" if ok else f"; expected {want}; got:\n  {said}")))
    return out


def decision_rename_checks(workdir):
    """decision-changes must see both sides of a rename: moving the plan into
    docs/requests/ deletes tasks/tasks.toml, which is not a decision record.
    Runs this tree's tools/plan.py in a throwaway repository of its own."""
    repo = workdir / "decision-rename"
    (repo / "tools").mkdir(parents=True)
    (repo / "tasks").mkdir()
    (repo / "docs/requests").mkdir(parents=True)
    (repo / "tools/plan.py").write_bytes((ROOT / "tools/plan.py").read_bytes())
    (repo / "tasks/tasks.toml").write_text("protected = []\n", encoding="utf-8")
    git = ["git", "-c", "user.name=gate-selftest-check", "-c", "user.email=gate-selftest-check@invalid",
           "-c", "init.defaultBranch=main"]

    def g(*args):
        subprocess.run(git + list(args), cwd=repo, check=True, capture_output=True)
    g("init", "-q")
    g("add", "-A")
    g("commit", "-q", "-m", "base")
    g("tag", "base")
    g("mv", "tasks/tasks.toml", "docs/requests/plan.md")
    g("commit", "-q", "-m", "D-99: move the plan")
    out = subprocess.run([sys.executable, "-I", "tools/plan.py", "decision-changes", "base"], cwd=repo,
                         capture_output=True, text=True)
    want = "plan: tasks/tasks.toml: not a decision record; this change needs a task id"
    ok = out.returncode != 0 and want in out.stderr.splitlines()
    return [("decision-changes sees the old path of a rename into docs/requests/", ok,
             f"exit {out.returncode}: {out.stderr.strip() or out.stdout.strip()}")]


def patch_size_checks(gs, cases, files, env, workdir):
    """A patch over MAX_PATCH_BYTES must fail the case before git apply reads
    it; one at the limit is applied. Text before the first "diff --git" line is
    ignored by git apply, so padding it changes nothing else."""
    good = next(c for c in cases if c["name"] == "decision-touches-gate")
    original = good["_patch"][good["change"]].read_bytes()
    out = []
    for label, size, want, needle in (
            ("control: a patch at the size limit", gs.MAX_PATCH_BYTES, "PASS", ""),
            ("a patch over the size limit", gs.MAX_PATCH_BYTES + 1, "FAIL",
             "over the size limit of {} bytes; the self-test refuses it before git apply")):
        patch = workdir / f"sized-{size}.patch"
        pad = size - len(original)
        patch.write_bytes(b"x" * (pad - 1) + b"\n" + original)
        case = dict(good, _patch={**good["_patch"], good["change"]: patch})
        read, real = [], gs.git

        def spy(cwd, e, *args, check=True):
            if args[:1] == ("apply",) and str(patch) in args:
                read.append(args)
            return real(cwd, e, *args, check=check)
        gs.git = spy
        try:
            verdict, detail = run_check(gs, cases, files, env, workdir, label, case["name"], None, case=case)
        finally:
            gs.git = real
        needle = needle.format(gs.MAX_PATCH_BYTES)
        ok = patch.stat().st_size == size and verdict == want and needle in detail and bool(read) == (want == "PASS")
        out.append((label, ok, f"runner said {verdict}, git apply read it {len(read)} time(s): "
                    f"{detail.splitlines()[0] if detail else ''}"
                    + ("" if ok else f"\n  expected {want} mentioning {needle!r}; got:\n  {detail}")))
    return out


def size_guard_checks(gs, cases, files, env, workdir):
    """The limits hold before anything is read: an oversized tree file is
    never opened by the comparison, a patch that is missing or not a regular
    file is refused, and a small binary patch that makes an oversized file
    fails the case before ratcheting reads it."""
    out = []
    big = workdir / "never-opened.bin"
    big.write_bytes(b"x" * (gs.MAX_TREE_FILE_BYTES + 1))
    opened = []

    def spy(*a, **kw):
        opened.append(a)
        return open(*a, **kw)
    gs.open = spy
    try:
        gs.tree_file_id(str(big), "never-opened.bin")
        said = "accepted"
    except gs.CaseError as e:
        said = str(e)
    finally:
        del gs.open
    out.append(("an oversized tree file is refused without being opened",
                "over the size limit" in said and not opened, f"{said}; opened {len(opened)} time(s)"))
    for label, path, needle in (("a patch that is a directory", workdir, "is not a regular file"),
                                ("a patch that is missing", workdir / "no-such.patch", "cannot read patch")):
        try:
            gs.check_patch_size(path, "x.patch")
            said = "accepted"
        except gs.CaseError as e:
            said = str(e)
        out.append((label, needle in said, said.splitlines()[0]))
    d = workdir / "mkbig"
    d.mkdir()

    def git(*args):
        return subprocess.run(["git", *args], cwd=d, env=env, check=True, capture_output=True, text=True).stdout
    git("init", "-q")
    (d / "inflated.bin").write_bytes(bytes(gs.MAX_TREE_FILE_BYTES + 1))
    git("add", "-A")
    patch = workdir / "inflated.patch"
    patch.write_text(git("diff", "--cached", "--binary"), encoding="utf-8")
    good = next(c for c in cases if c["name"] == "deleted-test")
    case = dict(good, name="inflating-patch", base=[*good["base"], "inflated.patch"],
                _patch={**good["_patch"], "inflated.patch": patch})
    read, real = [], gs.ratchet

    def ratchet_spy(*a):
        read.append(a)
        return real(*a)
    gs.ratchet = ratchet_spy
    label = "a small patch that makes an oversized file fails before ratcheting"
    try:
        verdict, detail = run_check(gs, cases, files, env, workdir, label, case["name"], None, case=case)
    finally:
        gs.ratchet = real
    ok = (verdict == "FAIL" and "tree file inflated.bin is over the size limit" in detail and not read
          and patch.stat().st_size <= gs.MAX_PATCH_BYTES)
    out.append((label, ok, f"runner said {verdict}, ratchet ran {len(read)} time(s): "
                f"{detail.splitlines()[0] if detail else ''}"))
    return out


def linked_scratch_checks(gs, cases, files, env, workdir):
    """A whole-gate rejection must still be credited when the scratch directory
    is reached through a symbolic link, as TMPDIR may be."""
    real = workdir / "linked-real"
    real.mkdir()
    link = workdir / "linked"
    link.symlink_to(real, target_is_directory=True)
    case = dict(next(c for c in cases if c["name"] == GATE_REJECT[0]), expect=GATE_REJECT[1])
    label = "control: a gate rejection with the scratch directory behind a link"
    places, real_where = [], gs.where

    def spy(cwd, root):
        places.append(real_where(cwd, root))
        return places[-1]
    gs.where = spy
    try:
        verdict, detail = gs.run_case(case, files, link, env, gate_runs(FAILING_CHECK))
    except gs.CaseError as e:
        verdict, detail = "FAIL", str(e)
    finally:
        gs.where = real_where
    # The checkout's own directory must still be seen as inside it.
    ok = verdict == "PASS" and set(places) == {os.curdir}
    return [(label, ok, f"runner said {verdict}, directories seen {sorted(set(places))}: "
             f"{detail.splitlines()[0] if detail else ''}")]


def read_bound_checks(gs, workdir):
    """The tree comparison asks for at most one byte past the limit."""
    f = workdir / "small.bin"
    f.write_bytes(b"x")
    asked = []

    class Spy:
        def __init__(self, *a, **kw):
            self.f = open(*a, **kw)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.f.close()

        def read(self, n=-1):
            asked.append(n)
            return self.f.read(n)
    gs.open = Spy
    try:
        gs.tree_file_id(str(f), "small.bin")
    finally:
        del gs.open
    ok = asked == [gs.MAX_TREE_FILE_BYTES + 1]
    return [("the tree comparison reads at most one byte past the limit", ok, f"read sizes asked for: {asked}")]


def expression_checks(gs):
    """The evaluator of the workflow's ${{ }} expressions fails closed."""
    ctx = {"a": "A", "b": ""}
    out = []

    def raises(expr):
        try:
            gs.expression(expr, ctx)
        except gs.CaseError as e:
            return True, str(e)
        except BaseException as e:  # a traceback is not a case message
            return False, f"{type(e).__name__}: {str(e)[:80]}"
        return False, "no error"

    deep = "format('{0}', " * 3000 + "a" + ")" * 3000
    ok, why = raises(deep)
    out.append(("a deeply nested format() is a case error, not a traceback", ok, why))
    for name, expr in (("an unknown name after a non-empty operand", "a || nope"),
                       ("unsupported syntax after a non-empty operand", "a || foo(a)"),
                       ("an unknown name after an empty operand", "b || nope")):
        ok, why = raises(expr)
        out.append((f"|| reads every operand: {name} is a case error", ok, why))
    for name, expr in (("a repeated placeholder", "format('{0}{0}', a)"),
                       ("an oversized argument index", "format('{" + "9" * 4301 + "}', a)")):
        ok, why = raises(expr)
        out.append((f"format rejects {name}", ok, why[:100]))
    values = [gs.expression(e, ctx) for e in ("a || b", "b || a", "b || b", "a || format('x{0}', a)",
                                               "b || format('origin/{0}', a)")]
    out.append(("|| keeps its value: the first non-empty operand, else the last",
                values == ["A", "A", "", "A", "origin/A"], f"values: {values}"))
    return out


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
        for name, ok, detail in (manifest_checks(gs, workdir) + symlink_checks(gs, cases, files, env, workdir)
                                 + required_checks(gs, cases, files, env, workdir)
                                 + patch_size_checks(gs, cases, files, env, workdir)
                                 + size_guard_checks(gs, cases, files, env, workdir)
                                 + linked_scratch_checks(gs, cases, files, env, workdir)
                                 + read_bound_checks(gs, workdir)
                                 + expression_checks(gs)
                                 + lead_warning_checks(gs, cases, files, env, workdir)
                                 + decision_rename_checks(workdir)):
            failed += not ok
            print(f"gate-selftest-check: {'ok' if ok else 'BROKEN'}: {name}: {detail}", flush=True)
    finally:
        gs.remove_tree(workdir)
    if failed:
        print(f"gate-selftest-check: FAIL: {failed} check(s) of the runner did not hold")
        return 1
    print("gate-selftest-check: PASS: the runner fails every broken copy and passes the controls")
    return 0


if __name__ == "__main__":
    sys.exit(main())
