package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

func FuzzParseArguments(f *testing.F) {
	f.Add("run-once\x00--mode\x00AUTOMATIC\x00--now\x001800000000")
	f.Add("run-once\x00--now\x0001")
	f.Add("run-once\x00--state")
	f.Fuzz(func(t *testing.T, line string) {
		args := strings.Split(line, "\x00")
		o, err := parseArguments(args)
		if err != nil {
			return
		}
		if args[0] != "run-once" || len(args) != 1+2*len(o.flags) {
			t.Fatalf("%q was taken as %v", args, o.flags)
		}
		for i := 1; i+1 < len(args); i += 2 {
			if got, ok := o.flags[args[i]]; !ok || got != args[i+1] {
				t.Fatalf("%q lost a flag", args)
			}
		}
		if _, given := o.flags["--now"]; given != (o.now != nil) {
			t.Fatalf("%q: --now and its value differ", args)
		}
	})
}

// eachMemberOnce is the test's own reading of a body, apart from the program's:
// one object of six strings, which are the three expected members, each once.
func eachMemberOnce(body []byte, id, digest string) bool {
	if !utf8.Valid(body) || !json.Valid(body) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	var tokens []json.Token
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false
		}
		tokens = append(tokens, token)
	}
	if len(tokens) != 8 || tokens[0] != json.Delim('{') || tokens[7] != json.Delim('}') {
		return false
	}
	want := map[string]string{"result": "RECEIVED", "transfer_id": id, "package_digest": digest}
	for pair := range slices.Chunk(tokens[1:7], 2) {
		name, named := pair[0].(string)
		value, text := pair[1].(string)
		expected, wanted := want[name]
		if !named || !text || !wanted || value != expected {
			return false
		}
		delete(want, name)
	}
	return true
}

// Nothing but the exact answer for what was sent acknowledges it.
func FuzzAcknowledges(f *testing.F) {
	id := receiptstest.ID(1).String()
	digest := strings.Repeat("ab", 32)
	exact := receivedBody(id, digest)
	f.Add(200, "application/json", "", []byte(exact))
	f.Add(200, "application/json", "gzip", []byte(exact))
	f.Add(202, "application/json", "", []byte(exact))
	f.Add(200, "application/json; charset=utf-8", "", []byte(exact))
	f.Add(200, "application/json", "", []byte(exact+"{}"))
	f.Add(200, "application/json", "", []byte(strings.Replace(exact, "}", `,"result":"RECEIVED"}`, 1)))
	f.Add(200, "application/json", "", []byte(`{"result":"COLLECTED",`+strings.TrimPrefix(exact, "{")))
	f.Add(200, "application/json", "", []byte(strings.Replace(exact, "}", `,"more":"x"}`, 1)))
	f.Add(200, "application/json", "", []byte(strings.Replace(exact, `"result"`, `"Result"`, 1)))
	f.Add(200, "application/json", "", []byte(`{"result":"RECEIVED"}`))
	f.Add(200, "application/json", "", []byte(`[`+exact+`]`))
	f.Fuzz(func(t *testing.T, status int, kind, encoding string, body []byte) {
		header := http.Header{"Content-Type": {kind}}
		if encoding != "" {
			header.Set("Content-Encoding", encoding)
		}
		if !acknowledges(status, header, body, id, digest) {
			return
		}
		if status != 200 || kind != "application/json" || encoding != "" || len(body) > maxAnswer ||
			!eachMemberOnce(body, id, digest) {
			t.Fatalf("%d %q %q %q acknowledged", status, kind, encoding, body)
		}
		if acknowledges(status, header, body, id, strings.Repeat("cd", 32)) ||
			acknowledges(status, header, body, receiptstest.ID(2).String(), digest) {
			t.Fatalf("%q acknowledges another transfer", body)
		}
	})
}

// Whatever an outbox entry holds, it is sent only if its two files are the very
// ones LOW-DROP could have made for this transfer.
func FuzzEntry(f *testing.F) {
	f.Add([]byte("x"), []byte("y"))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, pkg, receipt []byte) {
		fx := newFixture(t)
		good := fx.entry(1, shape{})
		c := mustConfigure(t, fx)
		e := good
		// An empty part stands for the good one, so that each is reached.
		if len(pkg) > 0 {
			e.pkg = pkg
		}
		if len(receipt) > 0 {
			e.receipt = receipt
		}
		fx.put(e)
		found, err := c.examine(fx.flags["--outbox"], e.name, func(receipts.ID) (stored, bool) {
			return stored{}, false
		})
		var no *rejected
		switch {
		case err == nil:
			if !bytes.Equal(found.pkg, good.pkg) || !bytes.Equal(found.receipt, good.receipt) {
				t.Fatalf("another entry than the good one passed")
			}
		case !errors.As(err, &no) || no.code == "":
			t.Fatalf("neither passed nor refused: %v", err)
		}
	})
}

// Whatever a record file holds, the state opens only if it is the record of its
// transfer, signed by an own promotion key.
func FuzzStateRecord(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("x"))
	f.Add([]byte{0xd2, 0x84})
	f.Fuzz(func(t *testing.T, content []byte) {
		fx := newFixture(t)
		c := mustConfigure(t, fx)
		id := receiptstest.ID(1)
		good := promotionOf(t, fx.promoter, id)
		if len(content) == 0 {
			content = good
		}
		dir := filepath.Join(fx.flags["--state"], "records")
		fx.must(os.Mkdir(dir, 0o700))
		fx.must(os.WriteFile(filepath.Join(dir, id.String()+".cose"), content, 0o600))
		s, err := openState(fx.flags["--state"], c.openRecord)
		if err != nil {
			if bytes.Equal(content, good) {
				t.Fatalf("a good record is refused: %v", err)
			}
			return
		}
		defer func() { fx.must(s.close()) }()
		held, ok := s.held(id)
		if !ok || !bytes.Equal(held.envelope, content) || held.promotion.TransferID != id || held.acknowledged {
			t.Fatalf("opened as %+v", held)
		}
		if _, err := c.openRecord(content); err != nil {
			t.Fatalf("opened a record that does not verify: %v", err)
		}
	})
}
