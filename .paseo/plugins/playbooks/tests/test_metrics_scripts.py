#!/usr/bin/env python3
"""T-241: tests of what the runs record (scripts/metrics_lib.py, the metrics
step and the scripts that record) and of the scripts of the escape_fix playbook.

    python3 -I .paseo/plugins/playbooks/tests/test_metrics_scripts.py

Each script runs in a throwaway repository, as in test_scripts.py beside this
file, with a stand-in for make. The parsers are fed lines made from the format
strings of the tools that print them, so that a changed message fails here.
Offline; no third-party packages.
"""
import ast
import importlib.util
import json
import os
import pathlib
import random
import re
import sys
import unittest

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent


def load(name, path):
    found = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


# The throwaway repository and the helpers of the script tests.
base = load("test_scripts_for_metrics", HERE / "test_scripts.py")
ROOT, SCRIPTS = base.ROOT, base.SCRIPTS
metrics = load("metrics_lib_under_test", SCRIPTS / "metrics_lib.py")
lib = load("units_lib_for_metrics", SCRIPTS / "units_lib.py")

SEED = 241


def fed(parser, lines):
    for line in lines:
        parser.line(line)
    return parser


def source_string(path, start):
    """The Go string literal of a source file that starts with start, with the
    literals joined to it by +: the shortest of several."""
    text = (ROOT / path).read_text(encoding="utf-8")
    found = re.findall('"' + re.escape(start) + r'(?:[^"\\]|\\.)*"(?:\s*\+\s*"(?:[^"\\]|\\.)*")*', text)
    assert found, f"{path} holds no message that starts {start!r}"
    parts = re.findall(r'"(?:[^"\\]|\\.)*"', min(found, key=len))
    return "".join(ast.literal_eval(part) for part in parts)


def printed(path, start, *values):
    """That message with the values in place of its verbs."""
    return source_string(path, start).replace("%d", "%s") % values


class Messages(unittest.TestCase):
    """What the parsers look for is what the tools print."""

    def test_the_gate_and_the_makefile_print_the_repeat_steps(self):
        gate = (ROOT / "scripts/gate.sh").read_text()
        self.assertIn(f'echo "{metrics.GateOutput.REPEAT}"', gate)
        self.assertIn(f'echo "{metrics.GateOutput.ACCEPTANCE}', (ROOT / "Makefile").read_text())

    def test_the_mutation_check_prints_the_score(self):
        line = printed("tools/mutation/judge.go", "verify-mutation: %d of %d mutant(s) are killed",
                       7, 9, "77.7%", 1, 70)
        self.assertEqual(fed(metrics.MutationOutput(), [line]).score, {"killed": 7, "total": 9})
        none = source_string("tools/mutation/judge.go", "verify-mutation: no mutant to judge")
        self.assertEqual(fed(metrics.MutationOutput(), [none]).score, {"killed": 0, "total": 0})

    def test_the_unit_loop_names_a_test_that_passes_only_sometimes(self):
        said = source_string("tools/unitloop/unit.go", "%s: %s passed in one run") % ("internal/a",
                                                                                      "TestA, TestB")
        self.assertEqual(metrics.unit_flakes(f"unitloop: cannot judge: unit internal/a:F: {said}\nmake: *** x"),
                         [metrics.named("unit-loop", "internal/a", t) for t in ("TestA", "TestB")])

    def test_verify_red_prints_what_is_read_of_it(self):
        session, main = "tools/verifyred/session.go", "tools/verifyred/main.go"
        got = fed(metrics.RedOutput(), [
            printed(session, "verify-red: base: %s: %s fails", "internal/a", "TestA"),
            printed(session, "verify-red: branch: %s: %s passes", "internal/a", "TestA"),
            printed(main, "verify-red: %s: %d added test(s), each fails", "base", 1),
            printed(main, "verify-red: %s: %d added test(s), each passes", "branch", 1)])
        self.assertEqual((list(got.failed_on_base), list(got.passed_on_branch), got.each_fails,
                          got.branch_judged, got.base_refused),
                         ([("internal/a", "TestA")], [("internal/a", "TestA")], 1, True, None))
        unbuilt = printed(session, "verify-red: base: %s: %s fails: does not build", "internal/a", "TestB", "why")
        self.assertEqual(fed(metrics.RedOutput(), [unbuilt]).failed_on_base, {})
        for side in ("base", "branch"):
            for line in (printed(main, "verify-red: %s: %d finding(s)", side, 2),
                         printed(main, "verify-red: %s: no Go tests added", side)):
                got = fed(metrics.RedOutput(), [line])
                self.assertEqual((got.base_refused is not None, got.branch_judged),
                                 (side == "base", side == "branch"), line)


class Parsers(unittest.TestCase):
    def test_the_gate_output_names_the_tests_that_failed_when_repeated(self):
        got = fed(metrics.GateOutput(), [
            "== verify", "--- FAIL: TestBeforeTheRepeats (0.00s)", "FAIL\tm/early\t0.1s",
            "== repeat changed tests to catch flakes",
            "--- FAIL: TestA (0.00s)", "    --- FAIL: TestA/sub (0.00s)", "--- FAIL: TestA (0.00s)",
            "FAIL", "FAIL\tm/internal/a\t0.2s", "--- FAIL: TestA (0.00s)", "FAIL\tm/internal/b\t0.2s",
            "--- FAIL: TestLast (0.00s)"])
        self.assertTrue(got.repeated)
        self.assertEqual(got.flaky(), [metrics.named("gate", p, t) for p, t in (
            ("m/internal/a", "TestA"), ("m/internal/b", "TestA"), ("", "TestLast"))])

    def test_the_acceptance_repeats_are_read_from_the_events(self):
        def event(action, test=None):
            e = {"Action": action, "Package": "m/tests/acceptance"}
            return json.dumps({**e, "Test": test} if test else e)
        got = fed(metrics.GateOutput(), [
            "== acceptance tests that must pass: everything already passing, plus this task's own",
            event("fail", "Test_AT_00_first_pass"),
            "verify-acceptance: repeating AT-01 20 times with the race detector",
            event("pass", "Test_AT_01"), event("fail", "Test_AT_02"), event("fail", "Test_AT_02/case"),
            event("fail"), "{not json", '{"Action": "fail", "Test": 3}', '{"x": 1}',
            "verify-acceptance: repeated go test exited 1"])
        self.assertTrue(got.repeated)
        self.assertEqual(got.flaky(), [metrics.named("gate", "m/tests/acceptance", "Test_AT_02")])

    def test_a_gate_that_stopped_before_the_repeats_looked_for_nothing(self):
        got = fed(metrics.GateOutput(), ["== verify", "--- FAIL: TestA (0.00s)", "gate stopped"])
        self.assertEqual((got.repeated, got.flaky()), (False, []))

    def test_a_failure_of_the_repeat_step_that_names_no_test_is_not_counted(self):
        got = fed(metrics.GateOutput(), [
            "== repeat changed tests to catch flakes",
            "verify-repeat: self-tests are over their time budget (60s a pass)", "FAIL\tm/a\t9s"])
        self.assertEqual((got.repeated, got.flaky()), (True, []))

    def test_the_names_kept_are_bounded(self):
        got = fed(metrics.GateOutput(), ["== repeat changed tests to catch flakes",
                                         *(f"--- FAIL: Test{'x' * 500}{n} (0s)" for n in range(500))])
        flaky = got.flaky()
        self.assertEqual(len(flaky), 1)
        self.assertEqual(len(flaky[0]["test"]), metrics.NAME_ROOM)
        got = fed(metrics.GateOutput(), ["== repeat changed tests to catch flakes",
                                         *(f"--- FAIL: Test{n} (0s)" for n in range(500))])
        self.assertEqual(len(got.flaky()), metrics.MAX_NAMES)
        said = "p: " + ", ".join(f"T{n}" for n in range(500)) + " passed in one run and failed or was skipped in another;"
        self.assertEqual(len(metrics.unit_flakes(said)), metrics.MAX_NAMES)

    def test_only_a_line_of_the_check_gives_a_score(self):
        for line in ("  | verify-mutation: 1 of 1 mutant(s) are killed (100.0%)",
                     "verify-mutation: p/p.go:5: Max: 0 of 5 mutant(s) killed",
                     "verify-mutation: 3 of 2 mutant(s) are killed (150.0%)",
                     "verify-mutation: -1 of 2 mutant(s) are killed (0%)",
                     " verify-mutation: no mutant to judge"):
            with self.subTest(line):
                self.assertIsNone(fed(metrics.MutationOutput(), [line]).score)

    def test_damaged_output_never_raises(self):
        rand = random.Random(SEED)
        seeds = [metrics.GateOutput.REPEAT, metrics.GateOutput.ACCEPTANCE + "x", "--- FAIL: T (0s)",
                 "FAIL\tp\t1s", '{"Action": "fail", "Test": "T", "Package": "p"}',
                 "verify-mutation: 1 of 2 mutant(s) are killed (50.0%)", "verify-red: base: d: T fails",
                 "verify-red: base: 1 added test(s), each fails", "d: T passed in one run and failed or was skipped in another;",
                 "{" * 5000, "[" * 5000]
        alphabet = 'abT01 :,{}[]"\\\t-=|%é\x00'
        for _ in range(400):
            lines = []
            for _ in range(rand.randrange(1, 12)):
                line = list(rand.choice(seeds))
                for _ in range(rand.randrange(0, 5)):
                    at = rand.randrange(len(line) + 1)
                    line[at:at + rand.randrange(0, 3)] = rand.choice(alphabet)
                lines.append("".join(line))
            fed(metrics.GateOutput(), lines).flaky()
            fed(metrics.MutationOutput(), lines)
            fed(metrics.RedOutput(), lines)
            metrics.unit_flakes("\n".join(lines))


class Recording(base.Repo):
    """What the scripts leave in the state directory."""

    def setUp(self):
        super().setUp()
        self.records = self.tmp / "metrics"

    def lines(self, name):
        path = self.records / name
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def events(self, run="run_1"):
        return self.lines(f"runs/{run}.jsonl")

    def make(self, text):
        bin_ = self.tmp / "path"
        bin_.mkdir(exist_ok=True)
        (bin_ / "make").write_text(text)
        (bin_ / "make").chmod(0o755)
        self.env.update(PATH=f"{bin_}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.tmp / "log"))

    def origin(self):
        """A remote the scripts can fetch, holding main."""
        origin = self.tmp / "origin.git"
        self.git("init", "-q", "--bare", "-b", "main", str(origin))
        self.git("remote", "add", "origin", str(origin))
        self.git("push", "-q", "origin", "main")
        return origin

    def write_record(self, run="run_1", workflow="task", status="completed", pr="", **env):
        return self.script("metrics", step="metrics.record", run=run, env=env, task_id="T-020",
                           workflow=workflow, run_status=status, pr_url=pr)

    def recorded(self, **kwargs):
        got = self.reported(self.write_record(**kwargs))
        self.assertEqual(got["outcome"], "recorded", got)
        return self.lines("records.jsonl")[-1]


class Ledgers(Recording):
    def route(self, step="review_verdict", attempt=1, verdict="approved", **env):
        return self.script("route", step=step, attempt=attempt, env=env, verdict=verdict, reason="r")

    def test_the_state_is_private_and_outside_the_checkout(self):
        self.reported(self.route())
        self.assertEqual((self.records.stat().st_mode & 0o077, (self.records / "runs").stat().st_mode & 0o077,
                          (self.records / "runs/run_1.jsonl").stat().st_mode & 0o077), (0, 0, 0))
        self.assertEqual(self.git("status", "--porcelain", "--ignored").strip(), "")

    def test_the_default_state_directory_is_under_xdg_state_home(self):
        home = self.tmp / "xdg"
        self.reported(self.route(STP_METRICS_STATE_DIR="", XDG_STATE_HOME=str(home)))
        self.assertTrue((home / "stp-metrics/runs/run_1.jsonl").is_file())

    def test_no_verdict_is_given_that_cannot_be_recorded(self):
        loose = self.tmp / "loose"
        loose.mkdir()
        loose.chmod(0o755)
        for bad, why in (("relative", "not an absolute path"), (str(self.repo / "state"), "inside the checkout"),
                         (str(loose), "not a private directory")):
            with self.subTest(bad):
                self.assert_no_judgement(self.route(STP_METRICS_STATE_DIR=bad), why)
        self.assertFalse((self.repo / "state").exists())
        self.assert_no_judgement(self.route(PLAYBOOK_RUN_ID="../up"), "PLAYBOOK_RUN_ID")
        self.assert_no_judgement(self.route(PLAYBOOK_RUN_ID=""), "PLAYBOOK_RUN_ID")

    def test_an_events_file_that_is_a_link_or_no_file_is_refused(self):
        self.reported(self.route())
        target = self.tmp / "target"
        target.write_text("")
        path = self.records / "runs/run_1.jsonl"
        path.unlink()
        path.symlink_to(target)
        self.assert_no_judgement(self.route(), "symbolic link")
        self.assertEqual(target.read_text(), "")
        self.assert_no_judgement(self.write_record(), "symbolic link")
        path.unlink()
        os.mkfifo(path)
        self.assertEqual(self.route().returncode, 1)
        self.assert_no_judgement(self.write_record(), "not a regular file")

    def test_a_damaged_ledger_gives_no_record(self):
        self.reported(self.route())
        path = self.records / "runs/run_1.jsonl"
        good = path.read_bytes()
        for name, data, why in (
                ("cut off", good + b'{"kind": "gate"', "ends in the middle"),
                ("no object", good + b"[1]\n", "not a JSON object"),
                ("no JSON", good + b"x\n", "not a JSON object"),
                ("an empty line", good + b"\n", "not a JSON object"),
                ("deep", good + b"[" * 60000 + b"\n", "not a JSON object"),
                ("no UTF-8", good + b'{"a": "\xff"}\n', "not a JSON object"),
                ("no kind", good + b"{}\n", "not one of this version"),
                ("a field missing", good + b'{"kind": "gate", "step": "g", "attempt": 1}\n', "not one of this version"),
                ("too long", good * (metrics.MAX_LEDGER_BYTES // len(good) + 1), "longer than")):
            with self.subTest(name):
                path.write_bytes(data)
                self.assert_no_judgement(self.write_record(), why)
        path.write_bytes(good)
        (self.records / "escapes.jsonl").write_text('{"escape": "x"}\n')
        self.assert_no_judgement(self.write_record(), "not one of this version")
        self.assertEqual(self.lines("records.jsonl"), [])

    def test_a_full_ledger_takes_nothing_more(self):
        self.reported(self.route())
        path = self.records / "runs/run_1.jsonl"
        data = path.read_bytes()
        path.write_bytes(data * (metrics.MAX_LEDGER_BYTES // len(data)))
        size = path.stat().st_size
        self.assert_no_judgement(self.route(attempt=2), "is full")
        self.assertEqual(path.stat().st_size, size)

    def test_an_entry_too_long_to_read_back_is_refused(self):
        with self.assertRaisesRegex(lib.Refused, "longer than"):
            metrics.append(lib, self.tmp / "ledger", {"x": "y" * metrics.MAX_ENTRY_BYTES})
        self.assertFalse((self.tmp / "ledger").exists())

    def test_only_the_review_verdict_is_a_review_run(self):
        for step in ("quality_verdict", "gate_verdict"):
            self.reported(self.route(step=step, verdict="rejected"))
        self.assertEqual(self.events(), [])
        self.reported(self.route(verdict="changes_requested"))
        self.assertEqual([(e["kind"], e["outcome"]) for e in self.events()], [("review", "rejected")])

    def test_a_record_of_a_run_that_saw_nothing_says_so(self):
        made = self.recorded(status="failed")
        self.assertRegex(made.pop("recorded_at"), r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$")
        self.assertEqual(made, {
            "version": 1, "run": "run_1", "task": "T-020", "workflow": "task", "run_status": "failed",
            "pull_request": False,
            "attempts": {"spec_checks": 0, "units": {}, "unit_attempts": 0, "rework": 0, "red_checks": 0,
                         "fix_runs": 0, "proof_runs": 0, "quality_runs": 0, "gate_runs": 0, "review_runs": 0},
            "flakes": {"count": None, "gate_runs_that_repeated": 0, "tests": []},
            "mutation": None,
            "escapes": {"this_run": [], "on_record_for_task": 0}})

    def test_escape_fix_counts_each_pass_of_the_fix_and_each_one_sent_back(self):
        def passed(attempt):
            self.reported(self.script("sent-back", step="sent_back", attempt=attempt))

        passed(1)
        made = self.recorded(workflow="escape_fix")["attempts"]
        self.assertEqual((made["fix_runs"], made["rework"]), (1, 0))
        # The same attempt run again, as after a restart of the daemon, counts once.
        for attempt in (2, 3, 3):
            passed(attempt)
        made = self.recorded(workflow="escape_fix")["attempts"]
        self.assertEqual((made["fix_runs"], made["rework"]), (3, 2))
        # In task the first pass builds nothing here: the unit loop counts it.
        made = self.recorded(workflow="task")["attempts"]
        self.assertEqual((made["fix_runs"], made["rework"]), (0, 2))

    def test_bad_inputs_give_no_record(self):
        for kwargs, why in (({"workflow": "factory"}, "PLAYBOOK_INPUT_WORKFLOW"),
                            ({"status": "canceled"}, "PLAYBOOK_INPUT_RUN_STATUS")):
            with self.subTest(**kwargs):
                self.assert_no_judgement(self.write_record(**kwargs), why)
        self.assertTrue(self.recorded(pr="stub:url")["pull_request"])
        self.assertFalse(self.recorded(pr="(none)")["pull_request"])


class JudgingScripts(Recording):
    """A run of task, script by script, and the record made of it."""

    def setUp(self):
        super().setUp()
        self.origin()
        self.make(base.CHECK_MAKE)

    def test_a_run_is_recorded_from_what_its_scripts_saw(self):
        spec = self.author()
        check = dict(step="spec_tests.check", task_id="T-020")
        self.reported(self.script("spec-check", spec_commit="HEAD", **check))
        self.reported(self.script("spec-check", attempt=2, spec_commit=spec, **check))
        self.write("internal/a/a.go", "package a // built\n")
        commit = self.commit()

        def quality(attempt, plan):
            return self.reported(self.script(
                "quality", step="quality.check", attempt=attempt, env={"FAKE_PLAN": json.dumps(plan)},
                task_id="T-020", spec_commit=spec))

        score = "verify-mutation: {} of 9 mutant(s) are killed ({}%), 0 of them by running out of time\n" \
                "verify-mutation: {}"
        quality(1, {"verify-quality": {"status": 2, "out": score.format(9, "100.0", "x")}})
        quality(2, {"verify-mutation": {"status": 2, "out": score.format(3, "33.3", "FAIL")}})
        quality(3, {"verify-mutation": {"out": score.format(8, "88.8", "mutants: PASS") + "\nverify-mutation: PASS"}})
        gate_sh = self.tmp / "gate-says"
        self.write("scripts/gate.sh", f'#!/bin/sh\ncat "{gate_sh}"\ngrep -q "gate: PASS" "{gate_sh}"\n')
        (self.repo / "scripts/gate.sh").chmod(0o755)
        commit = self.commit()

        def gate(attempt, says):
            gate_sh.write_text(says)
            return self.reported(self.script("gate", step="gate.run", attempt=attempt, task_id="T-020",
                                             checked_commit=commit))

        flaky = "== repeat changed tests to catch flakes\n--- FAIL: TestPut (0.00s)\nFAIL\tm/internal/a\t1s\n"
        self.assertEqual(gate(1, flaky)["outcome"], "rejected")
        self.assertEqual(gate(2, flaky)["outcome"], "rejected")
        self.assertEqual(gate(3, "== repeat changed tests to catch flakes\ngate: PASS T-020\n")["outcome"], "passed")
        for attempt, verdict in ((1, "changes_requested"), (2, "approved")):
            self.reported(self.script("route", step="review_verdict", attempt=attempt, verdict=verdict, reason="r"))
        for attempt in (1, 2, 3):
            self.reported(self.script("sent-back", step="sent_back", attempt=attempt))
        made = self.recorded(pr="stub:url")
        self.assertEqual(made["attempts"], {
            "spec_checks": 2, "units": {}, "unit_attempts": 0, "rework": 2, "red_checks": 0, "fix_runs": 0,
            "proof_runs": 0,
            "quality_runs": 3, "gate_runs": 3, "review_runs": 2})
        # The same test in two gate runs is one flaky test.
        self.assertEqual(made["flakes"], {"count": 1, "gate_runs_that_repeated": 3, "tests": [
            {"source": "gate", "package": "m/internal/a", "test": "TestPut"}]})
        self.assertEqual(made["mutation"], {"commit": self.git("rev-parse", "HEAD~1").strip(), "killed": 8,
                                            "total": 9, "percent": 88.8})
        # The failed coverage check ran no mutation check: its output gives no score.
        self.assertEqual([e["mutation"] for e in self.events() if e["kind"] == "quality"],
                         [None, {"killed": 3, "total": 9}, {"killed": 8, "total": 9}])

    def test_gates_that_repeated_and_saw_nothing_count_none_flaky(self):
        self.write("scripts/gate.sh", '#!/bin/sh\necho "== repeat changed tests to catch flakes"\necho "gate: PASS $1"\n')
        (self.repo / "scripts/gate.sh").chmod(0o755)
        commit = self.commit()
        gate = dict(step="gate.run", task_id="T-020", checked_commit=commit)
        self.reported(self.script("gate", **gate))
        # The same attempt run again, as after a restart of the daemon, counts once.
        self.reported(self.script("gate", **gate))
        made = self.recorded()
        self.assertEqual((made["attempts"]["gate_runs"], made["flakes"]["count"]), (1, 0))

    def test_a_gate_verdict_before_the_gate_ran_is_counted_without_looking_for_flakes(self):
        got = self.reported(self.script("gate", step="gate.run", task_id="T-020", checked_commit="0" * 40))
        self.assertEqual(got["outcome"], "rejected")
        made = self.recorded()
        self.assertEqual((made["attempts"]["gate_runs"], made["flakes"]["count"]), (1, None))

    def test_the_judging_scripts_give_no_verdict_without_a_record(self):
        self.write("scripts/gate.sh", '#!/bin/sh\necho "gate: PASS $1"\n')
        (self.repo / "scripts/gate.sh").chmod(0o755)
        spec = self.author()
        bad = {"STP_METRICS_STATE_DIR": "relative"}
        for name, step, inputs in (
                ("gate", "gate.run", {"task_id": "T-020", "checked_commit": spec}),
                ("quality", "quality.check", {"task_id": "T-020", "spec_commit": spec}),
                ("spec-check", "spec_tests.check", {"task_id": "T-020", "spec_commit": spec}),
                ("sent-back", "sent_back", {}),
                ("route", "review_verdict", {"verdict": "approved", "reason": "r"})):
            with self.subTest(name):
                attempt = 2 if name == "sent-back" else 1
                self.assert_no_judgement(self.script(name, step=step, attempt=attempt, env=bad, **inputs),
                                         "not an absolute path")
        # The first pass is counted too, so it gives no answer without a record either.
        self.assert_no_judgement(self.script("sent-back", step="sent_back", env=bad), "not an absolute path")


class UnitAttempts(Recording):
    def test_the_units_handed_out_and_a_flaky_stop_are_recorded(self):
        spec = self.author()
        self.make(base.FAKE_MAKE)
        out = self.tmp / "make-out"
        self.env["FAKE_OUT"] = str(out)

        def pick(attempt, env=(), item="internal/a:Parse"):
            out.write_text(base.next_report(item) + "\n")
            return self.reported(self.script("units-next", step="units.pick", attempt=attempt, env=dict(env),
                                             task_id="T-020", spec_commit=spec))

        for attempt, item in enumerate(("internal/a:Parse", "internal/a:Parse", "internal/a:Store.Put"), 1):
            self.assertEqual(pick(attempt, item=item)["outcome"], "item")
        said = ("unitloop: cannot judge: unit internal/a:Parse: internal/a: TestParse passed in one run and "
                "failed or was skipped in another; a test that passes only sometimes is failing\n")
        self.assertEqual(pick(4, {"FAKE_STATUS": "2", "FAKE_STDERR": said})["outcome"], "stop")
        made = self.recorded()
        self.assertEqual((made["attempts"]["units"], made["attempts"]["unit_attempts"]),
                         ({"internal/a:Parse": 2, "internal/a:Store.Put": 1}, 3))
        self.assertEqual(made["flakes"], {"count": 1, "gate_runs_that_repeated": 0, "tests": [
            {"source": "unit-loop", "package": "internal/a", "test": "TestParse"}]})


RED_BASE = "verify-red: base: internal/a: TestEscape fails"
RED_BRANCH = "verify-red: branch: internal/a: TestEscape fails on it"
# What verify-red says when only the test is added.
RED = "\n".join(["verify-red: branch: 1 Go test(s) added by the change", "verify-red: branch: 1 finding(s)",
                 "verify-red: base: 1 Go test(s) added by the change", RED_BASE,
                 "verify-red: base: 1 added test(s), each fails", "verify-red: FAIL"]) + "\n"
# And once the fix is there.
GREEN = "\n".join(["verify-red: branch: internal/a: TestEscape passes",
                   "verify-red: branch: 1 added test(s), each passes", RED_BASE,
                   "verify-red: base: 1 added test(s), each fails", "verify-red: PASS"]) + "\n"


class Escape(Recording):
    """A merged task T-020, and a branch off main."""

    def setUp(self):
        super().setUp()
        self.git("checkout", "-q", "main")
        self.write("internal/a/a.go", "package a // merged\n")
        self.commit("T-020: merged")
        self.origin()
        self.git("fetch", "-q", "origin")
        self.git("checkout", "-q", "-B", "task")
        self.make(base.FAKE_MAKE)
        self.out = self.tmp / "make-out"
        self.env["FAKE_OUT"] = str(self.out)

    def escape(self, name, step, attempt=1, env=(), **inputs):
        given = {"task_id": "T-020", "escape_id": "lost-page", "found_level": "L5", **inputs}
        return self.script(name, step=step, attempt=attempt, env=env, **given)

    def calls(self):
        log = self.tmp / "log"
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []

    def regression(self, files=None, subject="T-020: the test the escape slipped past"):
        for name, text in (files or {"internal/a/escape_test.go": "package a\n"}).items():
            self.write(name, text)
        return self.commit(subject)

    def red(self, commit, said=RED, status=2, env=(), attempt=1):
        self.out.write_text(said)
        return self.escape("escape-red", "red", attempt, {"FAKE_STATUS": str(status), **dict(env)},
                           test_commit=commit)

    def proof(self, commit, said=GREEN, status=0, env=(), tests="internal/a:TestEscape", attempt=1):
        self.out.write_text(said)
        return self.escape("escape-proof", "proof", attempt, {"FAKE_STATUS": str(status), **dict(env)},
                           test_commit=commit, tests=tests)


class EscapeOpen(Escape):
    def test_an_escape_of_a_merged_task_is_recorded_at_once(self):
        got = self.reported(self.escape("escape-open", "open"))
        self.assertEqual(got["outcome"], "opened", got)
        self.assertEqual(self.lines("escapes.jsonl"), [{
            "task": "T-020", "escape": "lost-page", "found_level": "L5", "lower_level_test": "none",
            "run": "run_1"}])
        made = self.recorded(workflow="escape_fix")
        self.assertEqual(made["escapes"], {"this_run": [
            {"id": "lost-page", "found_level": "L5", "lower_level_test": "none"}], "on_record_for_task": 1})
        # The same defect again, in another run, is one escape; another one is two.
        self.reported(self.script("escape-open", step="open", run="run_2", task_id="T-020", escape_id="lost-page",
                                  found_level="L5"))
        self.assertEqual(self.recorded(run="run_2")["escapes"]["on_record_for_task"], 1)
        self.reported(self.escape("escape-open", "open", 2, escape_id="second", found_level="L6"))
        self.assertEqual(self.recorded(run="run_3")["escapes"], {"this_run": [], "on_record_for_task": 2})

    def test_a_task_that_is_not_merged_or_not_known_is_refused(self):
        self.git("checkout", "-q", "main")
        self.write("tasks/tasks.toml", (self.repo / "tasks/tasks.toml").read_text()
                   + '[[task]]\nid = "T-021"\ntitle = "t"\nrole = "implementer"\ndepends = []\n'
                     'paths = ["internal/b/"]\nacceptance = []\ndone = "d"\n')
        # Naming the id without the colon and space is not being merged.
        self.commit("T-021 request: not merged")
        self.git("push", "-q", "origin", "main")
        for task, why in (("T-021", "is not merged"), ("T-099", "is not a task of the plan")):
            with self.subTest(task):
                got = self.reported(self.escape("escape-open", "open", task_id=task))
                self.assertEqual(got["outcome"], "refused", got)
                self.assertIn(why, got["summary"])
        self.assertEqual(self.lines("escapes.jsonl"), [])

    def test_a_commit_only_on_the_branch_does_not_merge_a_task(self):
        self.git("checkout", "-q", "main")
        self.git("reset", "-q", "--hard", "HEAD~1")
        self.git("push", "-q", "--force", "origin", "main")
        self.write("internal/a/a.go", "package a // not merged\n")
        self.commit("T-020: only here")
        self.assertEqual(self.reported(self.escape("escape-open", "open"))["outcome"], "refused")

    def test_bad_inputs_and_a_failed_fetch_give_no_judgement(self):
        for inputs, why in (({"found_level": "L3"}, "FOUND_LEVEL"), ({"found_level": "L7"}, "FOUND_LEVEL"),
                            ({"escape_id": "Has Space"}, "ESCAPE_ID"), ({"escape_id": "x" * 65}, "ESCAPE_ID"),
                            ({"task_id": "T-20"}, "TASK_ID")):
            with self.subTest(**inputs):
                self.assert_no_judgement(self.escape("escape-open", "open", **inputs), why)
        self.git("remote", "set-url", "origin", str(self.tmp / "gone"))
        self.assertEqual(self.escape("escape-open", "open").returncode, 1)
        self.assertEqual(self.lines("escapes.jsonl"), [])


class EscapeRed(Escape):
    def rejected(self, why, commit, **kwargs):
        got = self.reported(self.red(commit, **kwargs))
        self.assertEqual((got["outcome"], got["outputs"]["test_commit"], got["outputs"]["tests"]),
                         ("rejected", "none", "none"), got)
        self.assertIn(why, got["outputs"]["reason"])
        return got

    def test_a_test_that_fails_on_base_is_red(self):
        commit = self.regression({"internal/a/escape_test.go": "package a\n",
                                  "internal/a/testdata/page.bin": "x",
                                  "docs/requests/T-020.md": "a question\n"})
        got = self.reported(self.red(commit))
        self.assertEqual((got["outcome"], got["outputs"]["test_commit"], got["outputs"]["tests"]),
                         ("red", commit, "internal/a:TestEscape"), got)
        self.assertEqual(self.calls(),
                         [["-r", "-f", "Makefile", "--no-print-directory", "verify-red", "BASE=origin/main"]])
        self.assertEqual(self.lines("escapes.jsonl")[-1]["lower_level_test"], "red")

    def test_a_test_that_does_not_build_on_base_is_not_red(self):
        said = RED.replace(RED_BASE, RED_BASE + ": does not build on base: undefined: x")
        self.rejected("0 of 1 added test(s) ran on base", self.regression(), said=said)
        two = RED.replace("base: 1 added", "base: 2 added")
        self.rejected("1 of 2 added test(s) ran on base", self.git("rev-parse", "HEAD").strip(), said=two, attempt=2)
        self.assertEqual(self.lines("escapes.jsonl"), [])

    def test_a_finding_on_base_is_not_red(self):
        said = ("verify-red: branch: 1 added test(s), each passes\n"
                "verify-red: branch: internal/a: TestEscape passes\n"
                "verify-red: base: 1 finding(s)\nverify-red: FAIL\n")
        self.rejected("verify-red: base: 1 finding(s)", self.regression(), said=said)
        none = ("verify-red: branch: no Go tests added by the change; nothing to check\n"
                "verify-red: base: no Go tests added by the change; nothing to check\nverify-red: PASS\n")
        self.rejected("no Go tests added", self.git("rev-parse", "HEAD").strip(), said=none, status=0)

    def test_a_test_that_passes_on_one_side_of_the_same_code_is_flaky(self):
        said = RED.replace("verify-red: branch: 1 finding(s)",
                           "verify-red: branch: internal/a: TestEscape passes\n"
                           "verify-red: branch: 1 added test(s), each passes")
        self.rejected("these pass: internal/a:TestEscape", self.regression(), said=said)
        made = self.recorded(workflow="escape_fix")
        self.assertEqual((made["attempts"]["red_checks"], made["flakes"]["count"], made["flakes"]["tests"]), (1, 1, [
            {"source": "escape-red", "package": "internal/a", "test": "TestEscape"}]))

    def test_without_a_verdict_on_both_sides_there_is_no_judgement(self):
        commit = self.regression()
        for said in ("", "verify-red: base: cannot download base's modules\n",
                     RED.replace("verify-red: branch: 1 finding(s)\n", ""),
                     "verify-red: branch: 1 finding(s)\nverify-red: FAIL\n",
                     "  | " + RED.replace("\n", "\n  | ")):
            with self.subTest(said[:60]):
                self.assert_no_judgement(self.red(commit, said=said), "no verdict on both sides")

    def test_too_many_tests_are_refused(self):
        lines = [f"verify-red: base: internal/a: Test{n} fails" for n in range(21)]
        said = "\n".join(["verify-red: branch: 21 finding(s)", *lines,
                          "verify-red: base: 21 added test(s), each fails"])
        # Only the end of the output is kept for the reason; every line is read.
        self.rejected("more than one regression commit may add", self.regression(), said=said)

    def test_a_name_that_cannot_be_handed_on_is_refused(self):
        said = RED.replace("internal/a: TestEscape", "internal/a,b: TestEscape")
        self.rejected("cannot be handed on", self.regression(), said=said)

    def test_anything_but_new_tests_is_rejected_before_make_runs(self):
        start = self.git("rev-parse", "HEAD").strip()
        for files, subject, why in (
                ({"internal/a/escape_test.go": "package a\n", "internal/a/a.go": "package a // fixed\n"},
                 "T-020: t", "internal/a/a.go: before the fix, only new test files"),
                ({"internal/a/old_test.go": "package a // changed\n"}, "T-020: t",
                 "internal/a/old_test.go: before the fix"),
                ({"internal/a/escape.go": "package a\n"}, "T-020: t", "internal/a/escape.go: before the fix"),
                ({"internal/a/testdata/x": "x"}, "T-020: t", "no new _test.go file"),
                ({"internal/a/escape_test.go": "package a\n"}, "fix: t", "must start with 'T-020: '"),
                ({"internal/b/escape_test.go": "package b\n"}, "T-020: t", "internal/b/escape_test.go")):
            with self.subTest(why):
                self.git("reset", "-q", "--hard", start)
                self.rejected(why, self.regression(files, subject))
        self.assertEqual(self.calls(), [])

    def test_only_head_by_its_full_id_in_a_clean_checkout_is_judged(self):
        start = self.git("rev-parse", "HEAD").strip()
        self.rejected("there is no commit after", start)
        commit = self.regression()
        for given in ("HEAD", commit[:12], "none", ""):
            with self.subTest(given):
                self.rejected("full commit id", given)
        self.rejected("is not HEAD", start)
        self.write("internal/a/loose_test.go", "package a\n")
        self.rejected("uncommitted changes", commit)
        self.assertEqual(self.calls(), [])

    def test_an_edit_git_status_does_not_see_is_not_judged(self):
        commit = self.regression()
        self.hide_edit("internal/a/a.go", "merged", "hidden")
        self.rejected("differs from HEAD: internal/a/a.go", commit)
        self.assertEqual(self.calls(), [])

    def test_a_checkout_changed_while_the_tests_ran_is_rejected(self):
        commit = self.regression()
        self.rejected("the checkout changed while make verify-red ran", commit,
                      env={"FAKE_TOUCH": str(self.repo / "internal/a/a.go")})

    def test_a_makefile_read_before_makefile_gives_no_judgement(self):
        self.git("checkout", "-q", "main")
        self.write("GNUmakefile", "verify-red:\n")
        self.commit("T-020: shadow")
        self.git("push", "-q", "origin", "main")
        self.git("checkout", "-q", "-B", "task")
        self.assert_no_judgement(self.red(self.regression()), "make would read GNUmakefile")


class EscapeProof(Escape):
    def setUp(self):
        super().setUp()
        self.tests = self.regression()
        self.write("internal/a/a.go", "package a // fixed\n")
        self.fixed = self.commit("T-020: fix")

    def rejected(self, why, **kwargs):
        got = self.reported(self.proof(self.tests, **kwargs))
        self.assertEqual(got["outcome"], "rejected", got)
        self.assertIn(why, got["outputs"]["reason"])
        self.assertEqual([x for x in self.lines("escapes.jsonl") if x["lower_level_test"] == "proven"], [])

    def test_a_fix_that_turns_the_tests_green_is_proven_and_recorded(self):
        self.reported(self.escape("escape-open", "open"))
        got = self.reported(self.proof(self.tests))
        self.assertEqual(got["outcome"], "proven", got)
        self.assertIn(self.fixed[:12], got["outputs"]["reason"])
        made = self.recorded(workflow="escape_fix")
        self.assertEqual(made["escapes"], {"this_run": [
            {"id": "lost-page", "found_level": "L5", "lower_level_test": "proven"}], "on_record_for_task": 1})
        self.assertEqual(made["attempts"]["proof_runs"], 1)

    def test_a_fix_not_yet_there_is_rejected(self):
        self.git("reset", "-q", "--hard", self.tests)
        self.rejected("no fix is committed")
        self.assertEqual(self.calls(), [])

    def test_the_tests_and_what_judges_them_may_not_change(self):
        for name in ("internal/a/escape_test.go", "Makefile", "tools/verifyred/main.go",
                     "tools/unitloop/x", "scripts/export-tree.py", "deploy/dev/x", "go.work",
                     ".paseo/plugins/playbooks/scripts/escape-proof.orig"):
            with self.subTest(name):
                self.git("reset", "-q", "--hard", self.fixed)
                self.write(name, "changed\n")
                self.commit()
                self.rejected("changed since the tests author's commit")
        self.assertEqual(self.calls(), [])

    def test_a_test_commit_that_is_not_in_the_history_is_rejected(self):
        self.git("reset", "-q", "--hard", "origin/main")
        self.write("internal/a/a.go", "package a // another\n")
        self.commit("T-020: another")
        self.rejected("is not in the history of HEAD")

    def test_the_whole_of_verify_red_must_pass(self):
        for said, status in ((GREEN, 2), (GREEN.replace("verify-red: PASS", "verify-red: FAIL"), 0),
                             (GREEN + "and more\n", 0), ("verify-red: PASS\n", 0), ("", 0)):
            with self.subTest(status=status, said=said[-40:]):
                self.rejected("did not pass", said=said, status=status)

    def test_each_red_test_must_fail_on_base_and_pass_on_the_branch(self):
        self.rejected("not shown to fail on base and pass on the branch: internal/a:TestOther",
                      tests="internal/a:TestEscape,internal/a:TestOther")
        self.rejected("not shown", said=GREEN.replace("verify-red: branch: internal/a: TestEscape passes\n", ""))
        self.rejected("not shown", said=GREEN.replace(RED_BASE, RED_BASE + ": does not build on base: x"))

    def test_commits_of_another_task_and_loose_files_are_rejected(self):
        self.write("internal/a/new.go", "package a\n")
        self.rejected("uncommitted changes")
        self.commit("T-021: other")
        self.rejected("must start with 'T-020: '")
        self.assertEqual(self.calls(), [])

    def test_a_checkout_changed_while_the_tests_ran_is_rejected(self):
        self.rejected("uncommitted changes", env={"FAKE_TOUCH": str(self.repo / "internal/a/a.go")})

    def test_an_edit_git_status_does_not_see_is_not_proven(self):
        for name, old, new in (("internal/a/a.go", "fixed", "other"), ("Makefile", "next", "nest")):
            with self.subTest(name):
                self.git("reset", "-q", "--hard", self.fixed)
                self.hide_edit(name, old, new)
                self.rejected(name)
                self.write(name, (self.repo / name).read_text().replace(new, old))
        self.assertEqual(self.calls(), [])

    def test_bad_inputs_give_no_judgement(self):
        for kwargs, why in (({"tests": "none"}, "TESTS"), ({"tests": "a:T,"}, "TESTS"), ({"tests": ""}, "TESTS")):
            with self.subTest(**kwargs):
                self.assert_no_judgement(self.proof(self.tests, **kwargs), why)
        self.assert_no_judgement(self.proof("HEAD"), "TEST_COMMIT")


class EscapeQuality(Escape):
    """The quality step as escape_fix runs it: no unit spec."""

    def setUp(self):
        super().setUp()
        self.make(base.CHECK_MAKE)
        self.tests = self.regression()
        self.write("internal/a/a.go", "package a // fixed\n")
        self.commit("T-020: fix")

    def quality(self, **inputs):
        return self.script("quality", step="quality", task_id="T-020", spec_commit=self.tests, **inputs)

    def test_a_regression_commit_needs_no_unit_spec_only_when_the_step_says_so(self):
        self.assertEqual(self.reported(self.quality(unit_spec="none"))["outcome"], "passed")
        got = self.reported(self.quality())
        self.assertEqual(got["outcome"], "rejected")
        self.assertIn("does not add docs/units/T-020.toml", got["outputs"]["reason"])
        self.assert_no_judgement(self.quality(unit_spec="optional"), "PLAYBOOK_INPUT_UNIT_SPEC")

    def test_the_regression_test_is_still_guarded(self):
        self.write("internal/a/escape_test.go", "package a // weakened\n")
        self.commit()
        got = self.reported(self.quality(unit_spec="none"))
        self.assertIn("changed since the tests author's commit: internal/a/escape_test.go",
                      got["outputs"]["reason"])

    def test_a_commit_that_adds_nothing_guards_nothing_and_is_rejected(self):
        got = self.reported(self.script("quality", step="quality", task_id="T-020", unit_spec="none",
                                        spec_commit=self.git("rev-parse", "origin/main").strip()))
        self.assertEqual(got["outcome"], "rejected")
        self.assertIn("adds nothing", got["outputs"]["reason"])


class Roles(unittest.TestCase):
    def test_the_regression_tests_writer_is_not_on_the_implementers_provider(self):
        def provider(role):
            text = (base.PLAYBOOKS / "roles" / role / "role.yaml").read_text()
            return re.search(r"^  provider: (\S+)$", text, re.MULTILINE)[1]
        self.assertNotEqual(provider("regression-tests-writer"), provider("implementer"))


if __name__ == "__main__":
    # The helpers come from test_scripts.py; only this file's tests run here.
    unittest.main()
