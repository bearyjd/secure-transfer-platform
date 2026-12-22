package judge

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cut calls write with the stream in pieces of this size.
func cut(t *testing.T, stream []byte, size uint8, write func([]byte) (int, error)) {
	t.Helper()
	for piece := range slices.Chunk(stream, int(size)+1) {
		if n, err := write(piece); err != nil || n != len(piece) {
			t.Fatalf("a write of %d bytes: %d, %v", len(piece), n, err)
		}
	}
}

// holding is a search for the secret, and what it must have found in a stream.
func holding(secret, stream []byte) (heard *overheard, want bool) {
	secrets := NewSecrets()
	secrets.Add(ContentGiven, secret)
	return newOverheard(secrets), len(secret) >= shortestSecret && bytes.Contains(stream, secret)
}

// FuzzBoundedBuffer: however a stream is cut, its first bytes are kept up to the
// limit, more is noted, and a secret is heard wherever it is, kept or not.
func FuzzBoundedBuffer(f *testing.F) {
	secret := []byte("a synthetic secret")
	f.Add([]byte("short"), secret, uint8(0), uint8(5))
	f.Add(slices.Concat(make([]byte, 40), secret, []byte("after")), secret, uint8(6), uint8(10))
	f.Add(slices.Concat(secret, secret), secret[:7], uint8(255), uint8(0))
	f.Fuzz(func(t *testing.T, stream, secret []byte, size, limit uint8) {
		heard, want := holding(secret, stream)
		b := &boundedBuffer{limit: int(limit), heard: heard}
		cut(t, stream, size, b.Write)
		if kept := stream[:min(len(stream), int(limit))]; !bytes.Equal(b.buf.Bytes(), kept) {
			t.Fatalf("%q is kept of %q", b.buf.Bytes(), stream)
		}
		if b.overflowed != (len(stream) > int(limit)) {
			t.Fatalf("%d bytes with a limit of %d: more: %v", len(stream), limit, b.overflowed)
		}
		// A form of the value may be there by chance, so only a miss is wrong.
		if want && heard.secretHeld() == "" {
			t.Fatalf("%q is not heard in %q", secret, stream)
		}
	})
}

// FuzzRaceWatch: however standard error is cut, a race report is seen exactly if
// it is there, a secret is heard, and a short stream is shown as it is.
func FuzzRaceWatch(f *testing.F) {
	secret := []byte("a synthetic secret")
	f.Add([]byte("noise\n"+raceMarker+"\nnoise"), secret, uint8(3))
	// Cut before the last byte of the report.
	f.Add([]byte(raceMarker), secret, uint8(len(raceMarker)-2))
	f.Add([]byte(raceMarker[:len(raceMarker)-1]), secret, uint8(0))
	f.Add(slices.Concat([]byte(raceMarker[1:]), secret), secret, uint8(4))
	f.Add(bytes.Repeat([]byte("synthetic"), stderrKept/4), secret, uint8(200))
	f.Fuzz(func(t *testing.T, stream, secret []byte, size uint8) {
		heard, want := holding(secret, stream)
		w := &raceWatch{heard: heard}
		cut(t, stream, size, w.Write)
		if w.raced != bytes.Contains(stream, []byte(raceMarker)) {
			t.Fatalf("%q: a race report: %v", stream, w.raced)
		}
		if want && heard.secretHeld() == "" {
			t.Fatalf("%q is not heard in %q", secret, stream)
		}
		text := w.text()
		switch {
		case len(stream) == 0:
			stream = []byte("(empty)")
		case len(stream) > 2*stderrKept:
			stream = slices.Concat(stream[:stderrKept], []byte("\n[...]\n"), stream[len(stream)-stderrKept:])
		}
		if text != string(stream) {
			t.Fatalf("%q is shown for %q", text, stream)
		}
	})
}

// teller is the probe with a secret and a file that holds it in hexadecimal.
func teller(t testing.TB, secret []byte) (p Program, path, text string) {
	t.Helper()
	p = Build(t, "./tests/acceptance/fake/probe")
	p.Secrets.Add(ContentGiven, secret)
	text = hex.EncodeToString(secret)
	path = filepath.Join(t.TempDir(), "text")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, path, text
}

// asJSON is a text as a program that writes it in JSON gives it back.
func asJSON(t testing.TB, text string) any {
	t.Helper()
	b, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	var back any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

// FuzzInvoke: the arguments reach the program as they are, and a run that writes
// a secret fails, naming the stream and the kind and not showing it.
func FuzzInvoke(f *testing.F) {
	f.Add("--now", "", []byte("a synthetic secret"))
	f.Add("$(touch x)", "a b\n'\"\\", []byte("1234567"))
	f.Add("-\xff", "\u2028*", []byte{0, 0, 0, 0, 0, 0, 0, 0})
	f.Add("\x00", "a", []byte{})
	f.Fuzz(func(t *testing.T, one, two string, secret []byte) {
		result, err := Build(t, "./tests/acceptance/fake/probe").Invoke(t.Context(), "describe", one, two)
		if strings.Contains(one+two, "\x00") {
			// No program can be given such an argument.
			if err == nil {
				t.Fatalf("%q and %q were given to a program", one, two)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			args, ok := result.Line["args"].([]any)
			if !ok || !slices.Equal(args, []any{asJSON(t, one), asJSON(t, two)}) {
				t.Fatalf("%q and %q reached the program as %q", one, two, result.Line["args"])
			}
		}

		p, path, text := teller(t, secret)
		_, err = p.Invoke(t.Context(), "tell", "stderr", path, "answer", "0", "{}\n")
		if len(secret) < shortestSecret {
			if err != nil {
				t.Fatalf("a run with no secret of %d bytes or more: %v", shortestSecret, err)
			}
			return
		}
		if err == nil || !strings.Contains(err.Error(), "standard error holds "+ContentGiven+", in hexadecimal") ||
			strings.Contains(err.Error(), text) {
			t.Fatalf("a run that wrote %q: %v", text, err)
		}
	})
}

// FuzzSpawnAndReady: the arguments reach a spawned program as they are. Ready
// returns only a readiness line, and fails under its label. A secret written
// before the line fails it, whatever the line, and is not shown.
func FuzzSpawnAndReady(f *testing.F) {
	secret := []byte("a synthetic secret")
	f.Add("the start", `{"ready":true,"address":"x"}`, secret)
	f.Add("%s\n", `{"ready":false}`, secret)
	f.Add("", "\n{\"ready\":true}", []byte("1234567"))
	f.Add("no such argument", "\x00", secret)
	f.Fuzz(func(t *testing.T, label, text string, secret []byte) {
		first, _, _ := strings.Cut(text, "\n")
		_, notReady := parseReady([]byte(first + "\n"))
		p := Build(t, "./tests/acceptance/fake/probe")
		started := false
		verdict := Record(t, func(r testing.TB) {
			run := p.Spawn(r, "answer", "0", text+"\n")
			started = true
			<-run.exited
			if out, _ := run.stdout.bytes(); string(out) != text+"\n" {
				t.Errorf("%q reached the program as %q", text, out)
			}
			if line := run.Ready(r, label); line["ready"] != true {
				t.Errorf("%q is taken for a readiness line", text)
			}
		})
		if started == strings.Contains(text, "\x00") {
			t.Fatalf("a program given %q: started: %v", text, started)
		}
		if verdict.Failed != (!started || notReady != nil) {
			t.Fatalf("%q: failed: %v\n%s", text, verdict.Failed, verdict.Text())
		}
		if started && verdict.Failed && !strings.Contains(verdict.Text(), label+": ") {
			t.Fatalf("the failure does not say %q:\n%s", label, verdict.Text())
		}

		p, path, told := teller(t, secret)
		verdict = Record(t, func(r testing.TB) {
			p.Spawn(r, "tell", "stderr", path, "serve", "ok").Ready(r, label)
		})
		if len(secret) < shortestSecret {
			if verdict.Failed {
				t.Fatalf("a service with no secret of %d bytes or more:\n%s", shortestSecret, verdict.Text())
			}
			return
		}
		if !verdict.Failed || !strings.Contains(verdict.Text(), "standard error holds "+ContentGiven+", in hexadecimal") ||
			strings.Contains(verdict.Text(), told) {
			t.Fatalf("a service that wrote %q:\n%s", told, verdict.Text())
		}
	})
}
