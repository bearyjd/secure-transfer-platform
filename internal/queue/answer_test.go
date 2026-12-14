package queue

import (
	"net/http"
	"strings"
	"testing"
)

var sent = Package{TransferID: "01000000-0001-7000-8000-000000000000", Digest: strings.Repeat("a", 64)}

func jsonHeader() http.Header { return http.Header{"Content-Type": {"application/json"}} }

func TestParseAnswer(t *testing.T) {
	ok := acknowledgement("COLLECTED", sent.TransferID, sent.Digest)
	held := quarantineAnswer("CONFLICT", sent.TransferID, sent.Digest)
	doubt := Answer{Code: CodeNotAcknowledged}
	for _, c := range []struct {
		label  string
		status int
		body   string
		want   Answer
	}{
		{"collected", 200, ok, Answer{Result: "COLLECTED"}},
		{"duplicate", 200, acknowledgement("DUPLICATE", sent.TransferID, sent.Digest), Answer{Result: "DUPLICATE"}},
		{"white space", 200, " \n" + strings.ReplaceAll(ok, ",", " ,\t") + "\r\n", Answer{Result: "COLLECTED"}},
		{"at the length limit", 200, ok + strings.Repeat(" ", maxAnswer-len(ok)), Answer{Result: "COLLECTED"}},
		{"over the length limit", 200, ok + strings.Repeat(" ", maxAnswer-len(ok)+1), doubt},
		{"held for a conflict", 409, held, Answer{Held: true, Code: "CONFLICT"}},
		{"held for an inconsistency", 409, quarantineAnswer("INCONSISTENT", sent.TransferID, sent.Digest),
			Answer{Held: true, Code: "INCONSISTENT"}},
		{"another code", 409, quarantineAnswer("WRONG_ROUTE", sent.TransferID, sent.Digest), doubt},
		{"a 409 body at 200", 200, held, doubt},
		{"a 200 body at 409", 409, ok, doubt},
		{"201", 201, ok, doubt},
		{"202", 202, ok, doubt},
		{"204", 204, "", doubt},
		{"500", 500, ok, doubt},
		{"received", 200, acknowledgement("RECEIVED", sent.TransferID, sent.Digest), doubt},
		{"quarantined at 200", 200, acknowledgement("QUARANTINED", sent.TransferID, sent.Digest), doubt},
		{"lower case", 200, acknowledgement("collected", sent.TransferID, sent.Digest), doubt},
		{"another id", 200, acknowledgement("COLLECTED", "other", sent.Digest), doubt},
		{"another digest", 200, acknowledgement("COLLECTED", sent.TransferID, strings.Repeat("b", 64)), doubt},
		{"a digest in capitals", 200, acknowledgement("COLLECTED", sent.TransferID, strings.Repeat("A", 64)), doubt},
		{"a member more", 200, strings.Replace(ok, "{", `{"more":"x",`, 1), doubt},
		{"a member twice", 200, strings.Replace(ok, "{", `{"result":"COLLECTED",`, 1), doubt},
		{"a member in capitals", 200, strings.Replace(ok, "result", "Result", 1), doubt},
		{"a member missing", 200, `{"result":"COLLECTED","transfer_id":"` + sent.TransferID + `"}`, doubt},
		{"a number", 200, strings.Replace(ok, `"COLLECTED"`, "1", 1), doubt},
		{"a nested value", 200, strings.Replace(ok, `"COLLECTED"`, `["COLLECTED"]`, 1), doubt},
		{"null", 200, strings.Replace(ok, `"COLLECTED"`, "null", 1), doubt},
		{"two objects", 200, ok + ok, doubt},
		{"something after", 200, ok + "x", doubt},
		{"an array", 200, "[" + ok + "]", doubt},
		{"a byte order mark", 200, "\xef\xbb\xbf" + ok, doubt},
		{"not UTF-8", 200, ok + "\xff", doubt},
		{"cut short", 200, ok[:len(ok)-1], doubt},
		{"a trailing comma", 200, ok[:len(ok)-1] + ",}", doubt},
		{"no comma", 200, strings.Replace(ok, ",", " ", 1), doubt},
		{"empty", 200, "", doubt},
	} {
		if got := ParseAnswer(c.status, jsonHeader(), []byte(c.body), sent); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.label, got, c.want)
		}
	}
	for label, header := range map[string]http.Header{
		"no content type":      {},
		"text":                 {"Content-Type": {"text/plain"}},
		"with a parameter":     {"Content-Type": {"application/json; charset=utf-8"}},
		"in capitals":          {"Content-Type": {"Application/JSON"}},
		"twice":                {"Content-Type": {"application/json", "application/json"}},
		"a content encoding":   {"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}},
		"an identity encoding": {"Content-Type": {"application/json"}, "Content-Encoding": {"identity"}},
	} {
		if got := ParseAnswer(200, header, []byte(ok), sent); got != doubt {
			t.Errorf("%s: %+v", label, got)
		}
	}
	// Nothing matches a package that is not named.
	empty := `{"result":"COLLECTED","transfer_id":"","package_digest":""}`
	if got := ParseAnswer(200, jsonHeader(), []byte(empty), Package{}); got != doubt {
		t.Errorf("no package: %+v", got)
	}
}

func FuzzParseAnswer(f *testing.F) {
	f.Add(200, "application/json", []byte(acknowledgement("COLLECTED", sent.TransferID, sent.Digest)))
	f.Add(409, "application/json", []byte(quarantineAnswer("CONFLICT", sent.TransferID, sent.Digest)))
	f.Add(200, "text/plain", []byte(`{"result":`))
	f.Fuzz(func(t *testing.T, status int, contentType string, body []byte) {
		got := ParseAnswer(status, http.Header{"Content-Type": {contentType}}, body, sent)
		settled := got.Result != "" || got.Held
		if !settled {
			if got.Code != CodeNotAcknowledged {
				t.Errorf("%+v", got)
			}
			return
		}
		text := string(body)
		switch {
		case contentType != "application/json" || len(body) > maxAnswer:
			t.Errorf("settled: %q, %d bytes", contentType, len(body))
		case got.Result != "" && (got.Held || got.Code != "" || status != 200):
			t.Errorf("acknowledged at %d: %+v", status, got)
		case got.Held && status != 409:
			t.Errorf("held at %d", status)
		}
		members, ok := stringObject(body)
		if !ok || members["transfer_id"] != sent.TransferID || members["package_digest"] != sent.Digest {
			t.Errorf("settled on %q", text)
		}
	})
}

// FuzzStoredPackage reads names found in the quarantine, which an entry of the
// spool may have chosen.
func FuzzStoredPackage(f *testing.F) {
	f.Add("01000000-0001-7000-8000-000000000000.pkg.1.quarantined")
	f.Add("entry.1.refused")
	f.Fuzz(func(t *testing.T, stored string) {
		name, suffix, ok := storedPackage(stored)
		if ok && (!strings.HasPrefix(stored, name+".") || !strings.HasSuffix(stored, "."+suffix) || len(name) != 40) {
			t.Errorf("%q: %q, %q", stored, name, suffix)
		}
	})
}
