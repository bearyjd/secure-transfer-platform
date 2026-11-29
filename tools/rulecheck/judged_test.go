package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

const at990 = `package synthetic

import "testing"

func Test_AT_990(t *testing.T) {
	if accepted("modified") {
		t.Fatalf("a modified authorization was accepted")
	}
	t.Run("original", func(t *testing.T) {
		if !accepted("original") {
			t.Errorf("the original was rejected")
		}
	})
}
`

func judgedLines(t *testing.T, base, head string, ids ...string) []string {
	t.Helper()
	root, old := t.TempDir(), t.TempDir()
	if base != "" {
		writeTree(t, old, map[string]string{"tests/acceptance/synthetic/at990_test.go": base})
	}
	if head != "" {
		writeTree(t, root, map[string]string{"tests/acceptance/synthetic/at990_test.go": head})
	}
	fs, err := judged(root, old, ids)
	if err != nil {
		t.Fatalf("judged: %v", err)
	}
	lines := []string{}
	for _, f := range fs {
		lines = append(lines, f.String())
	}
	return lines
}

func TestJudgedFatalfBecameLogf(t *testing.T) {
	head := strings.Replace(at990, "t.Fatalf(", "t.Logf(", 1)
	wantLines(t, judgedLines(t, at990, head, "AT-990"), []string{
		"tests/acceptance/synthetic/at990_test.go:7: weakened-assertion: Test_AT_990 is judged by AT-990 and its t.Fatalf became t.Logf, so the failure no longer fails the test",
	})
}

func TestJudgedErrorfInSubtestBecameLog(t *testing.T) {
	head := strings.Replace(at990, "t.Errorf(", "t.Log(", 1)
	wantLines(t, judgedLines(t, at990, head, "AT-990"), []string{
		"tests/acceptance/synthetic/at990_test.go:11: weakened-assertion: Test_AT_990 is judged by AT-990 and its t.Errorf became t.Log, so the failure no longer fails the test",
	})
}

func TestJudgedLostACheck(t *testing.T) {
	head := strings.Replace(at990, "\tif accepted(\"modified\") {\n\t\tt.Fatalf(\"a modified authorization was accepted\")\n\t}\n", "", 1)
	if head == at990 {
		t.Fatal("fixture edit did not apply")
	}
	wantLines(t, judgedLines(t, at990, head, "AT-990"), []string{
		"tests/acceptance/synthetic/at990_test.go:5: weakened-assertion: Test_AT_990 is judged by AT-990 and has 1 failing check(s) where BASE had 2; a judged test must not lose one",
	})
}

func TestJudgedPermittedChanges(t *testing.T) {
	added := strings.Replace(at990, "\tt.Run(", "\tif !accepted(\"x\") {\n\t\tt.Fatal(\"x\")\n\t}\n\tt.Run(", 1)
	reworded := strings.Replace(at990, "a modified authorization was accepted", "modified: accepted", 1)
	stricter := strings.Replace(at990, "t.Errorf(", "t.Fatalf(", 1)
	for name, head := range map[string]string{"added": added, "reworded": reworded, "stricter": stricter, "same": at990} {
		if got := judgedLines(t, at990, head, "AT-990"); len(got) != 0 {
			t.Errorf("%s: findings %q, want none", name, got)
		}
	}
}

func TestJudgedOnlyTheJudgedIds(t *testing.T) {
	head := strings.Replace(at990, "t.Fatalf(", "t.Logf(", 1)
	if got := judgedLines(t, at990, head, "AT-991"); len(got) != 0 {
		t.Fatalf("findings %q for a test the change is not judged by", got)
	}
	if got := judgedLines(t, at990, head); len(got) != 0 {
		t.Fatalf("findings %q with no judged id", got)
	}
}

func TestJudgedNewOrRemovedTest(t *testing.T) {
	if got := judgedLines(t, "", at990, "AT-990"); len(got) != 0 {
		t.Fatalf("findings %q for a new test", got)
	}
	if got := judgedLines(t, at990, "", "AT-990"); len(got) != 0 {
		t.Fatalf("findings %q for a removed test (verify-acceptance reports it)", got)
	}
}

func TestJudgedTwoDeclarations(t *testing.T) {
	root, old := t.TempDir(), t.TempDir()
	writeTree(t, old, map[string]string{"tests/acceptance/synthetic/at990_test.go": at990})
	writeTree(t, root, map[string]string{
		"tests/acceptance/synthetic/at990_test.go": at990,
		"tests/acceptance/other/at990_test.go":     strings.Replace(at990, "package synthetic", "package other", 1),
	})
	fs, err := judged(root, old, []string{"AT-990"})
	if err != nil {
		t.Fatalf("judged: %v", err)
	}
	if len(fs) != 1 || fs[0].rule != "judged-test-ambiguous" {
		t.Fatalf("findings %v, want one judged-test-ambiguous", fs)
	}
}

func TestJudgedRejectsBadInput(t *testing.T) {
	root := t.TempDir()
	if _, err := judged(root, root, []string{"AT-990; rm"}); err == nil {
		t.Fatal("judged accepted a malformed id")
	}
	if _, err := judged(root, filepath.Join(root, "missing"), []string{"AT-990"}); err == nil {
		t.Fatal("judged accepted a missing base")
	}
	writeTree(t, root, map[string]string{"tests/acceptance/broken_test.go": "package broken\n\nfunc (\n"})
	if _, err := judged(root, t.TempDir(), []string{"AT-990"}); err == nil {
		t.Fatal("judged accepted a file it could not parse")
	}
}

func TestRunExitStatus(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := run(t.Context(), nil, &out, &errOut); got != 2 {
		t.Fatalf("run with no command = %d, want 2", got)
	}
	if got := run(t.Context(), []string{"nope"}, &out, &errOut); got != 2 {
		t.Fatalf("run with an unknown command = %d, want 2", got)
	}
	if got := run(t.Context(), []string{"judged"}, &out, &errOut); got != 2 {
		t.Fatalf("judged without -base = %d, want 2", got)
	}
}

func FuzzJudged(f *testing.F) {
	f.Add(at990, strings.Replace(at990, "t.Fatalf(", "t.Logf(", 1))
	f.Add("package p\n", "package p\nfunc Test_AT_990(t *testing.T) {}\n")
	f.Fuzz(func(t *testing.T, base, head string) {
		root, old := t.TempDir(), t.TempDir()
		writeTree(t, old, map[string]string{"tests/acceptance/a_test.go": base})
		writeTree(t, root, map[string]string{"tests/acceptance/a_test.go": head})
		// Any input either parses and is compared, or fails the check.
		_, _ = judged(root, old, []string{"AT-990"})
	})
}
