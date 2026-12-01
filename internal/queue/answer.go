package queue

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"unicode/utf8"
)

// maxAnswer is the length of the longest answer to an upload.
const maxAnswer = 4096

// The results of an answer (docs/ACCEPTANCE.md section 6.3).
const (
	resultCollected   = "COLLECTED"
	resultDuplicate   = "DUPLICATE"
	resultQuarantined = "QUARANTINED"
)

// Answer is what an answer to an upload means. Exactly one of these holds:
// Result is set and the package is acknowledged; Held is true and Code says why
// the receiver quarantined it; or neither, and the package stays queued for the
// reason in Code.
type Answer struct {
	Result string
	Held   bool
	Code   string
}

// ParseAnswer judges the answer to the upload of one package. Only two answers
// change what becomes of it: status 200 with exactly the members result
// (COLLECTED or DUPLICATE), transfer_id and package_digest, and status 409 with
// exactly result (QUARANTINED), transfer_id, package_digest and code (CONFLICT
// or INCONSISTENT). In both, id and digest are those of what was sent, the one
// content type is application/json, with no parameter, the content has no
// encoding and the body is at most 4096 bytes. Anything else is
// NOT_ACKNOWLEDGED.
func ParseAnswer(status int, header http.Header, body []byte, sent Package) Answer {
	doubt := Answer{Code: CodeNotAcknowledged}
	if !slices.Equal(header.Values("Content-Type"), []string{"application/json"}) ||
		len(header.Values("Content-Encoding")) != 0 || len(body) > maxAnswer {
		return doubt
	}
	members, ok := stringObject(body)
	if !ok || sent.TransferID == "" || sent.Digest == "" ||
		members["transfer_id"] != sent.TransferID || members["package_digest"] != sent.Digest {
		return doubt
	}
	result, code := members["result"], members["code"]
	switch {
	case status == http.StatusOK && len(members) == 3 &&
		(result == resultCollected || result == resultDuplicate):
		return Answer{Result: result}
	case status == http.StatusConflict && len(members) == 4 && result == resultQuarantined &&
		(code == CodeConflict || code == CodeInconsistent):
		return Answer{Held: true, Code: code}
	}
	return doubt
}

// stringObject reads a body that is exactly one JSON object whose members are
// all strings, none given twice.
func stringObject(body []byte) (map[string]string, bool) {
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	members := map[string]string{}
	for d.More() {
		name, ok := stringToken(d)
		if !ok {
			return nil, false
		}
		value, ok := stringToken(d)
		if _, twice := members[name]; !ok || twice {
			return nil, false
		}
		members[name] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return members, true
}

func stringToken(d *json.Decoder) (string, bool) {
	token, err := d.Token()
	if err != nil {
		return "", false
	}
	s, ok := token.(string)
	return s, ok
}
