package judge_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// telling is a probe that writes a secret, in a form of its own on each stream.
type telling struct {
	judge.Program
	seed  []byte
	files map[string]string
}

func tells(t testing.TB) telling {
	t.Helper()
	p := telling{Program: probe(t), seed: make([]byte, 32), files: map[string]string{}}
	if _, err := rand.Read(p.seed); err != nil {
		t.Fatal(err)
	}
	p.Secrets = judge.NewSecrets()
	for stream, text := range map[string]string{
		"stdout": hex.EncodeToString(p.seed), "stderr": base64.StdEncoding.EncodeToString(p.seed),
	} {
		p.files[stream] = filepath.Join(t.TempDir(), "text")
		if err := os.WriteFile(p.files[stream], []byte("synthetic: "+text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// args has the probe write to the stream and go on as the mode says.
func (p telling) args(stream string, mode ...string) []string {
	return append([]string{"tell", stream, p.files[stream]}, mode...)
}

// register makes the seed a secret.
func (p telling) register(t testing.TB) {
	t.Helper()
	if err := p.Secrets.AddKey(p.seed); err != nil {
		t.Fatal(err)
	}
}

// names fails the test unless the failure names the stream and the kind of
// secret and shows nothing of the value.
func (p telling) names(t *testing.T, stream, text string) {
	t.Helper()
	want := map[string]string{
		"stdout": "standard output holds a private key the program was given, in hexadecimal",
		"stderr": "standard error holds a private key the program was given, in base64",
	}[stream]
	if !strings.Contains(text, want) {
		t.Errorf("the failure does not say %q", want)
	}
	for _, form := range []string{
		string(p.seed), hex.EncodeToString(p.seed), base64.StdEncoding.EncodeToString(p.seed),
	} {
		if strings.Contains(text, form) {
			t.Error("the failure repeats the secret")
		}
	}
}

// TestARunThatTellsASecretFails: however a run ends, and whatever else is wrong
// with it, it fails for the secret and shows neither stream.
func TestARunThatTellsASecretFails(t *testing.T) {
	t.Parallel()
	for name, mode := range map[string][]string{
		"accepted": {"answer", "0", "{}\n"}, "refused": {"answer", "3", `{"code":"X"}` + "\n"},
		"another status": {"answer", "1", ""}, "killed by a signal": {"kill"}, "a panic": {"panic"},
		"a data race": {"race", "0"}, "a race report": {"report"}, "a child left": {"child", "detached"},
		"a file left": {"write", "cwd"}, "past its deadline": {"hang"}, "too long": {"long", "1048577"},
	} {
		for _, stream := range []string{"stdout", "stderr"} {
			t.Run(name+"/"+stream, func(t *testing.T) {
				t.Parallel()
				p := tells(t)
				p.register(t)
				if name == "past its deadline" {
					p.Deadline = short
				}
				if _, err := p.Invoke(t.Context(), p.args(stream, mode...)...); err == nil {
					t.Fatal("it is answered")
				} else {
					p.names(t, stream, err.Error())
				}
			})
		}
	}
	// Both streams are named, and nothing is said of a program with no secrets.
	p := tells(t)
	twice := p.args("stdout", p.args("stderr", "answer", "0", "{}\n")...)
	p.register(t)
	_, err := p.Invoke(t.Context(), twice...)
	if err == nil {
		t.Fatal("a run that tells a secret on both streams is answered")
	}
	p.names(t, "stdout", err.Error())
	p.names(t, "stderr", err.Error())
	p.Secrets = nil
	if _, err := p.Invoke(t.Context(), p.args("stderr", "answer", "0", "{}\n")...); err != nil {
		t.Fatalf("a program with no secrets: %v", err)
	}
}

// TestARunningProgramThatTellsASecretFails: the same for a service and for a run
// that is killed, wherever the judge first looks.
func TestARunningProgramThatTellsASecretFails(t *testing.T) {
	t.Parallel()
	// ready is a service that has written the text and said it is ready before
	// the text is a secret, so that what ends it finds it.
	ready := func(t testing.TB, p telling, args ...string) *judge.Running {
		t.Helper()
		r := p.Spawn(t, args...)
		r.Ready(t, "ready")
		p.register(t)
		return r
	}
	for name, c := range map[string]struct {
		streams string
		body    func(testing.TB, telling, string)
	}{
		"before it is ready": {"stdout", func(t testing.TB, p telling, stream string) {
			p.register(t)
			p.Spawn(t, p.args(stream, "serve", "ok")...).Ready(t, "ready")
		}},
		"ends before it is ready": {"stdout stderr", func(t testing.TB, p telling, stream string) {
			p.register(t)
			p.Spawn(t, p.args(stream, "serve", "nothing")...).Ready(t, "ready")
		}},
		"ended": {"stderr", func(t testing.TB, p telling, stream string) {
			ready(t, p, p.args(stream, "serve", "ok")...).Terminate(t, "ended")
		}},
		"ended on its own": {"stderr", func(t testing.TB, p telling, stream string) {
			r := ready(t, p, p.args(stream, "serve", "ends")...)
			<-r.Done()
			r.Terminate(t, "ended")
		}},
		"ended with another status": {"stderr", func(t testing.TB, p telling, stream string) {
			ready(t, p, p.args(stream, "serve", "status")...).Terminate(t, "ended")
		}},
		"killed": {"stderr", func(t testing.TB, p telling, stream string) {
			ready(t, p, p.args(stream, "serve", "ok")...).Kill(t, "killed")
		}},
		"killed when it had ended": {"stderr", func(t testing.TB, p telling, stream string) {
			r := ready(t, p, p.args(stream, "serve", "ends")...)
			<-r.Done()
			r.Kill(t, "killed")
		}},
		"left to the end of the test": {"stderr", func(t testing.TB, p telling, stream string) {
			ready(t, p, p.args(stream, "serve", "ok")...)
		}},
		"at a crash point": {"stdout stderr", func(t testing.TB, p telling, stream string) {
			p.register(t)
			p.Crashed(t, "a crash point", p.args(stream, "crash", "kills")...)
		}},
		"at a crash point that is missed": {"stdout stderr", func(t testing.TB, p telling, stream string) {
			p.register(t)
			p.Crashed(t, "a crash point", p.args(stream, "crash", "answers")...)
		}},
	} {
		for stream := range strings.FieldsSeq(c.streams) {
			t.Run(name+"/"+stream, func(t *testing.T) {
				t.Parallel()
				p := tells(t)
				verdict := judge.Record(t, func(t testing.TB) { c.body(t, p, stream) })
				if !verdict.Failed {
					t.Fatal("it passes")
				}
				p.names(t, stream, verdict.Text())
			})
		}
	}
}
