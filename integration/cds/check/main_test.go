package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const id = "01927f3a-8c11-7abc-9def-0123456789ab"

type bench struct{ spool, flow, packages, egress, dest, quarantine string }

func newBench(t *testing.T) bench {
	t.Helper()
	root := t.TempDir()
	b := bench{
		spool: filepath.Join(root, "spool"), packages: filepath.Join(root, "packages"),
		egress: filepath.Join(root, "egress"), dest: filepath.Join(root, "dest"),
		quarantine: filepath.Join(root, "quarantine"),
	}
	b.flow = filepath.Join(b.spool, "route-high")
	for _, dir := range []string{b.flow, b.packages, b.egress, b.dest, b.quarantine} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// expect runs a command and requires its exit status and exactly this standard
// output.
func expect(t *testing.T, status int, line string, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	got := run(args, &stdout, &stderr)
	if line != "" {
		line += "\n"
	}
	if got != status || stdout.String() != line {
		t.Fatalf("%q\nexit %d with %q\nwant %d with %q\nstandard error: %s", args, got, stdout.String(), status, line,
			stderr.String())
	}
	if status != exitDone && status != exitRefused && stderr.Len() == 0 {
		t.Errorf("%q: nothing said on standard error", args)
	}
	return stderr.String()
}

func (b bench) submit(change ...string) []string {
	args := []string{
		"submit", "--spool", b.spool, "--route", "HIGH", "--transfer-id", id,
		"--package", filepath.Join(b.packages, "package"), "--size", "7", "--max-package-size", "10",
	}
	for pair := range slices.Chunk(change, 2) {
		for i := range args[:len(args)-1] {
			if args[i] == pair[0] {
				args[i+1] = pair[1]
			}
		}
	}
	return args
}

func (b bench) status(route string) []string {
	return []string{"status", "--transfer-id", id, "--route", route, "--spool", b.spool}
}

func (b bench) receive(limit string) []string {
	return []string{
		"receive", "--spool", b.egress, "--dest", b.dest, "--quarantine", b.quarantine, "--max-package-size", limit,
	}
}

func TestSubmitAndStatus(t *testing.T) {
	b := newBench(t)
	put(t, filepath.Join(b.packages, "package"), "package")
	expect(t, exitDone, `{"status":"UNKNOWN","transfer_id":"`+id+`"}`, b.status("HIGH")...)
	expect(t, exitDone, `{"status":"PENDING","transfer_id":"`+id+`","flow":"route-high","size":7}`, b.submit()...)
	expect(t, exitDone, `{"status":"PENDING","transfer_id":"`+id+`"}`, b.status("HIGH")...)
	expect(t, exitRefused, `{"code":"ALREADY_PENDING"}`, b.submit()...)
	expect(t, exitRefused, `{"code":"FLOW_UNAVAILABLE"}`, b.status("LOW")...)
	expect(t, exitRefused, `{"code":"BAD_ROUTE"}`, b.status("high")...)
	expect(t, exitRefused, `{"code":"BAD_TRANSFER_ID"}`, b.submit("--transfer-id", "")...)
	expect(t, exitRefused, `{"code":"BAD_ROUTE"}`, b.submit("--route", "")...)
	expect(t, exitRefused, `{"code":"FLOW_UNAVAILABLE"}`, b.submit("--spool", "")...)
}

// A missing or invalid limit is CONFIG_INVALID, before anything else.
func TestLimit(t *testing.T) {
	b := newBench(t)
	put(t, filepath.Join(b.packages, "package"), "package")
	for _, limit := range []string{"", "0", "010", "-1", "+10", " 10", "10 ", "1e1", "67108865", "unlimited"} {
		expect(t, exitRefused, `{"code":"CONFIG_INVALID"}`, b.submit("--max-package-size", limit)...)
		expect(t, exitRefused, `{"code":"CONFIG_INVALID"}`, b.submit("--max-package-size", limit, "--route", "x")...)
		expect(t, exitRefused, `{"code":"CONFIG_INVALID"}`, b.receive(limit)...)
	}
	submit, receive := b.submit(), b.receive("10")
	expect(t, exitRefused, `{"code":"CONFIG_INVALID"}`, submit[:len(submit)-2]...)
	expect(t, exitRefused, `{"code":"CONFIG_INVALID"}`, receive[:len(receive)-2]...)
	expect(t, exitRefused, `{"code":"PACKAGE_OVER_LIMIT"}`, b.submit("--max-package-size", "6")...)
	if left, err := os.ReadDir(b.flow); err != nil || len(left) != 0 {
		t.Errorf("the flow holds %v, %v", left, err)
	}
}

func TestReceive(t *testing.T) {
	b := newBench(t)
	empty := `{"received":[],"duplicates":[],"refused":[]}`
	expect(t, exitDone, empty, b.receive("10")...)
	name := id + ".pkg"
	put(t, filepath.Join(b.egress, name), "package")
	expect(t, exitDone, `{"received":[{"name":"`+name+`","size":7}],"duplicates":[],"refused":[]}`, b.receive("10")...)
	put(t, filepath.Join(b.egress, name), "package")
	expect(t, exitDone, `{"received":[],"duplicates":[{"name":"`+name+`"}],"refused":[]}`, b.receive("10")...)
	put(t, filepath.Join(b.egress, name), "PACKAGE")
	put(t, filepath.Join(b.egress, "a\nb.pkg"), "package")
	expect(t, exitRefused, `{"received":[],"duplicates":[],"refused":[{"name":"`+name+`","code":"CONFLICT"},`+
		`{"name":"a\nb.pkg","code":"BAD_NAME"}]}`, b.receive("10")...)
	expect(t, exitDone, empty, b.receive("10")...)
	args := b.receive("10")
	args[2] += "-gone"
	expect(t, exitRefused, `{"code":"SPOOL_UNAVAILABLE"}`, args...)
}

// A fault is neither done nor refused, and says nothing on standard output.
func TestFaults(t *testing.T) {
	b := newBench(t)
	expect(t, exitFault, "", b.submit()...) // no package file
	name := id + ".pkg"
	put(t, filepath.Join(b.egress, name), "package")
	if err := os.MkdirAll(filepath.Join(b.dest, "."+name+".stp.tmp", "kept"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(b.egress, "bad.pkg"), "bad")
	said := expect(t, exitFault, "", b.receive("10")...)
	if !strings.Contains(said, name) || !strings.Contains(said, "refused 1") {
		t.Errorf("standard error says %q", said)
	}
	if strings.Contains(said, "package\n") {
		t.Errorf("standard error holds package contents: %q", said)
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteFailure(t *testing.T) {
	b := newBench(t)
	for _, args := range [][]string{b.status("HIGH"), b.status("high")} {
		if got := run(args, failing{}, io.Discard); got != exitFault {
			t.Errorf("exit %d, want %d", got, exitFault)
		}
	}
	if got := run(nil, io.Discard, failing{}); got != exitFault {
		t.Errorf("no standard error: exit %d, want %d", got, exitFault)
	}
}

func TestUsage(t *testing.T) {
	b := newBench(t)
	put(t, filepath.Join(b.packages, "package"), "package")
	submit, status, receive := b.submit(), b.status("HIGH"), b.receive("10")
	cases := [][]string{
		nil, {""}, {"Submit"}, {"send"}, {"--spool", b.spool, "status"},
		append(slices.Clone(status), "--route", "HIGH"),
		append(slices.Clone(status), "--max-package-size", "10"),
		append(slices.Clone(status), "extra"),
		append(slices.Clone(status), "--dest"),
		append(slices.Clone(receive), "--route", "HIGH"),
		receive[:len(receive)-1],
		{"status", "--spool=" + b.spool, "--route", "HIGH", "--transfer-id", id},
	}
	// Each required flag left out.
	for _, whole := range [][]string{submit, status, receive} {
		for i := 1; i < len(whole); i += 2 {
			if whole[i] != limitFlag {
				cases = append(cases, slices.Concat(whole[:i], whole[i+2:]))
			}
		}
	}
	for _, size := range []string{"", "-1", "+7", "07", "00", " 7", "7 ", "7.0", "0x7", "7_0", "18446744073709551616"} {
		cases = append(cases, b.submit("--size", size))
	}
	for _, args := range cases {
		expect(t, exitUsage, "", args...)
	}
	if left, err := os.ReadDir(b.flow); err != nil || len(left) != 0 {
		t.Errorf("a usage error submitted: %v, %v", left, err)
	}
	// Zero and the highest number are sizes, if not this package's.
	for _, size := range []string{"0", "18446744073709551615"} {
		expect(t, exitRefused, `{"code":"SIZE_MISMATCH"}`, b.submit("--size", size)...)
	}
}

// Arguments are anyone's: the command parses them or says that it cannot.
func FuzzRunArguments(f *testing.F) {
	f.Add("submit", "--size", "7")
	f.Add("status", "--route", "HIGH")
	f.Add("receive", "--max-package-size", "x")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, command, flag, value string) {
		// With one flag only, nothing is complete enough to be carried out.
		var stdout, stderr bytes.Buffer
		got := run([]string{command, flag, value}, &stdout, &stderr)
		if got != exitUsage || stdout.Len() != 0 {
			t.Fatalf("exit %d with %q", got, stdout.String())
		}
	})
}

func FuzzPlainDecimal(f *testing.F) {
	for _, seed := range []string{"0", "1", "007", "18446744073709551615", "18446744073709551616", "-0", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		n, err := plainDecimal(text)
		if err != nil {
			if n != 0 {
				t.Fatalf("%q: %d with %v", text, n, err)
			}
			return
		}
		if text == "" || strings.Trim(text, "0123456789") != "" || len(text) > 1 && text[0] == '0' {
			t.Fatalf("%q was read as %d", text, n)
		}
	})
}

// An entry in sent/ or rejected/ neither refuses a submit nor is changed by it
// (docs/ACCEPTANCE.md section 4.2).
func TestSubmitBesideEarlierCopies(t *testing.T) {
	b := newBench(t)
	put(t, filepath.Join(b.packages, "package"), "package")
	flow := filepath.Join(b.spool, "route-high")
	for _, place := range []string{"sent", "rejected"} {
		if err := os.Mkdir(filepath.Join(flow, place), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pending := `{"status":"PENDING","transfer_id":"` + id + `","flow":"route-high","size":7}`
	expect(t, exitDone, pending, b.submit()...)
	for _, place := range []string{"sent", "rejected"} {
		moved := filepath.Join(flow, place, id+".pkg")
		if err := os.Rename(filepath.Join(flow, id+".pkg"), moved); err != nil {
			t.Fatal(err)
		}
		put(t, moved, "the earlier copy")
		expect(t, exitDone, pending, b.submit()...)
		got, err := os.ReadFile(moved) //nolint:gosec // A file the test made.
		if err != nil || string(got) != "the earlier copy" {
			t.Errorf("%s holds %q, %v", place, got, err)
		}
	}
}
