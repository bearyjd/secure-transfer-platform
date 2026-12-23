package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

func mustParse(t *testing.T, args []string) options {
	t.Helper()
	o, err := parseArguments(args)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func mustConfigure(t *testing.T, f *fixture) config {
	t.Helper()
	c, err := configure(mustParse(t, f.args()), f.environment())
	f.must(err)
	return c
}

func TestUsage(t *testing.T) {
	f := newFixture(t)
	good := f.args()
	for label, args := range map[string][]string{
		"nothing":             nil,
		"another subcommand":  append([]string{"serve"}, good[1:]...),
		"an unknown flag":     append(slices.Clone(good), "--approver", "x"),
		"a flag twice":        append(slices.Clone(good), "--mode", "AUTOMATIC"),
		"a flag with nothing": append(slices.Clone(good), "--now"),
		"a loose argument":    append(slices.Clone(good), "x"),
		"--now with a sign":   {"run-once", "--now", "+1"},
		"--now with a zero":   {"run-once", "--now", "01"},
		"--now too large":     {"run-once", "--now", "253402300800"},
		"--now empty":         {"run-once", "--now", ""},
	} {
		f.stdout.Reset()
		f.stderr.Reset()
		if got := run(context.Background(), args, f.environment()); got != exitUsage ||
			f.stdout.Len() != 0 || f.stderr.Len() == 0 || len(f.drops) != 0 {
			t.Errorf("%s: exit %d, line %q", label, got, f.stdout.String())
		}
	}
}

func TestEveryFlagIsRequired(t *testing.T) {
	for _, name := range []string{
		"--appliance", "--signing-key", "--outbox", "--state", "--destination", "--mode", "--high-drop",
		"--server-ca", "--server-cert", "--client-cert", "--client-key",
	} {
		f := newFixture(t)
		f.put(f.entry(1, shape{}))
		delete(f.flags, name)
		f.refusedRun(name+" absent", "CONFIG_INVALID")
		f.flags[name] = ""
		f.refusedRun(name+" empty", "CONFIG_INVALID")
	}
}

func TestAGODEBUGSettingOfTLSIsRefused(t *testing.T) {
	f := newFixture(t)
	f.put(f.entry(1, shape{}))
	t.Setenv("GODEBUG", "tlsmlkem=0")
	f.refusedRun("GODEBUG", "CONFIG_INVALID")
	if !strings.Contains(f.stderr.String(), "tlsmlkem") || len(f.drops) != 0 {
		t.Errorf("%d clients: %s", len(f.drops), f.stderr.String())
	}
}

func TestConfigurationThatIsRefused(t *testing.T) {
	for label, spoil := range map[string]func(f *fixture){
		"no appliance file": func(f *fixture) { f.flags["--appliance"] = filepath.Join(f.dir, "none") },
		"an appliance file that is none": func(f *fixture) {
			f.flags["--appliance"] = f.file("bad", []byte("x"))
		},
		"an appliance file that is too long": func(f *fixture) {
			f.flags["--appliance"] = f.file("long", make([]byte, appliance.Limit+1))
		},
		"an appliance file that is a pipe": func(f *fixture) {
			path := filepath.Join(f.dir, "pipe")
			f.must(syscall.Mkfifo(path, 0o600))
			f.flags["--appliance"] = path
		},
		"another role": func(f *fixture) {
			r := f.record()
			r.role, r.own = appliance.LowGateway, nil
			f.configure(r)
		},
		"no promotion key in the record": func(f *fixture) {
			r := f.record()
			r.own = r.own[:1]
			f.configure(r)
		},
		"a signing key that is not an own promotion key": func(f *fixture) {
			f.flags["--signing-key"] = f.file("other.key", receiptstest.Key(f.t).Seed())
		},
		"the receipt key as the signing key": func(f *fixture) {
			f.flags["--signing-key"] = f.file("receipt.key", f.lowReceipt.Seed())
		},
		"a signing key that is short": func(f *fixture) {
			f.flags["--signing-key"] = f.file("short.key", f.promoter.Seed()[:31])
		},
		"a signing key that is long": func(f *fixture) {
			f.flags["--signing-key"] = f.file("long.key", append(f.promoter.Seed(), '\n'))
		},
		"itself as the destination":   func(f *fixture) { f.flags["--destination"] = receiptstest.LowDrop },
		"a destination that is no id": func(f *fixture) { f.flags["--destination"] = "HIGH DROP" },
		"manual mode":                 func(f *fixture) { f.flags["--mode"] = "MANUAL" },
		"selective mode":              func(f *fixture) { f.flags["--mode"] = "SELECTIVE" },
		"a mode in small letters":     func(f *fixture) { f.flags["--mode"] = "automatic" },
		"no server authority":         func(f *fixture) { f.flags["--server-ca"] = filepath.Join(f.dir, "none") },
		"no server certificate":       func(f *fixture) { f.flags["--server-cert"] = f.dir },
		"no client certificate": func(f *fixture) {
			f.flags["--client-cert"] = f.file("long.pem", make([]byte, maxPEM+1))
		},
		"no client key": func(f *fixture) { f.flags["--client-key"] = filepath.Join(f.dir, "none") },
	} {
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			e := f.put(f.entry(1, shape{}))
			good := maps.Clone(f.flags)
			spoil(f)
			state := f.snapshot(good["--state"])
			f.refusedRun(label, "CONFIG_INVALID")
			if len(f.drops) != 0 || f.snapshot(good["--state"]) != state {
				t.Fatal("a refused run made a client or changed the state")
			}
			f.flags = good
			f.configure(f.record())
			f.expect("the good case", lines{acknowledged: []string{ack(e)}}, e)
		})
	}
}

func TestTheRealClientRefusesWhatIsNotItsForm(t *testing.T) {
	f := newFixture(t)
	env := f.environment()
	env.connect = system().connect
	if got := run(context.Background(), f.args(), env); got != exitRefused ||
		f.stdout.String() != `{"code":"CONFIG_INVALID"}`+"\n" {
		t.Fatalf("exit %d, line %q", got, f.stdout.String())
	}
	if _, err := system().connect("http://127.0.0.1:1", mtls.HighDropName, mtls.ClientFiles{}); err == nil {
		t.Fatal("a client was made of nothing")
	}
}

func TestTheChecksOnTheWholeRunComeInOrder(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	outbox, state := f.flags["--outbox"], f.flags["--state"]
	r := f.record()
	r.environment = appliance.Production
	f.configure(r)
	f.flags["--outbox"], f.flags["--state"] = filepath.Join(f.dir, "no-outbox"), filepath.Join(f.dir, "no-state")
	f.flags["--mode"] = "MANUAL"
	f.refusedRun("everything wrong", "CONFIG_INVALID")
	f.flags["--mode"] = "AUTOMATIC"
	f.connect = errors.New("not a URL")
	f.refusedRun("no client", "CONFIG_INVALID")
	f.connect = nil
	f.refusedRun("--now in production", "TEST_CLOCK_REFUSED")
	f.now = 0
	f.refusedRun("no outbox", "OUTBOX_UNAVAILABLE")
	f.flags["--outbox"] = outbox
	f.refusedRun("no state", "STATE_UNAVAILABLE")
	f.flags["--state"] = state
	f.expect("a production appliance without --now", lines{acknowledged: []string{ack(e)}}, e)
}

func TestTheDirectories(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	outbox, state := f.flags["--outbox"], f.flags["--state"]
	link := func(name, to string) string {
		path := filepath.Join(f.dir, name)
		f.must(os.Symlink(to, path))
		return path
	}
	inOutbox := filepath.Join(outbox, ".inside")
	f.must(os.Mkdir(inOutbox, 0o700))
	above := f.directory("above")
	below := filepath.Join(above, "below")
	f.must(os.Mkdir(below, 0o700))
	before := f.snapshot(outbox)
	for _, c := range []struct{ label, outbox, state, code string }{
		{"an outbox that is a file", f.flags["--appliance"], state, "OUTBOX_UNAVAILABLE"},
		{"an outbox that is a link", link("outbox-link", outbox), state, "OUTBOX_UNAVAILABLE"},
		{"a state that is a file", outbox, f.flags["--appliance"], "STATE_UNAVAILABLE"},
		{"a state that is a link", outbox, link("state-link", state), "STATE_UNAVAILABLE"},
		{"the outbox as the state", outbox, outbox, "STATE_UNAVAILABLE"},
		{"a state in the outbox", outbox, inOutbox, "STATE_UNAVAILABLE"},
		{"a state in the outbox by a link", outbox, link("to-outbox", outbox) + "/.inside", "STATE_UNAVAILABLE"},
		{"an outbox in the state", below, above, "STATE_UNAVAILABLE"},
	} {
		f.flags["--outbox"], f.flags["--state"] = c.outbox, c.state
		f.refusedRun(c.label, c.code)
	}
	if f.snapshot(outbox) != before {
		t.Fatal("the outbox was changed")
	}
	f.flags["--outbox"], f.flags["--state"] = outbox, state
	f.expect("the good case", lines{acknowledged: []string{ack(e)}}, e)
}

func TestOneRunHoldsTheState(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	held, err := openState(f.flags["--state"], mustConfigure(t, f).openRecord)
	f.must(err)
	f.refusedRun("another holds it", "STATE_UNAVAILABLE")
	f.must(held.close())
	f.expect("given up", lines{acknowledged: []string{ack(e)}}, e)
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputThatCannotBeWritten(t *testing.T) {
	f := newFixture(t)
	for label, args := range map[string][]string{
		"an answer": f.args(), "a refusal": {"run-once"},
	} {
		env := f.environment()
		env.stdout = brokenWriter{}
		if got := run(context.Background(), args, env); got != exitFault {
			t.Errorf("%s: exit %d", label, got)
		}
		env.stdout, env.stderr = &f.stdout, brokenWriter{}
		f.stdout.Reset()
		if got := run(context.Background(), []string{"run-once"}, env); got != exitFault || f.stdout.Len() != 0 {
			t.Errorf("%s: with no standard error: exit %d, line %q", label, got, f.stdout.String())
		}
	}
}

// The example lists, as documentation, exactly the flags a run requires.
func TestTheExampleNamesTheFlags(t *testing.T) {
	file, err := os.Open("../../config/promotion.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	args := []string{"run-once"}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		name, value, ok := strings.Cut(lines.Text(), ":")
		if !ok || strings.HasPrefix(name, "#") {
			continue
		}
		value, _, _ = strings.Cut(value, "#")
		args = append(args, "--"+name, strings.Trim(strings.TrimSpace(value), `"`))
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	o := mustParse(t, args)
	f := newFixture(t)
	for name := range f.flags {
		if o.flags[name] == "" {
			t.Errorf("the example gives no %s", name)
		}
	}
	if len(o.flags) != len(f.flags) {
		t.Errorf("the example gives %d flags, a run takes %d", len(o.flags), len(f.flags))
	}
	if o.flags["--mode"] != "AUTOMATIC" {
		t.Errorf("the example's mode is %q", o.flags["--mode"])
	}
}
