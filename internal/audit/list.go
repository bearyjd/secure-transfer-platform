package audit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// MaxListBytes is the largest list of receipts that is read
// (docs/ACCEPTANCE.md section 9.2).
const MaxListBytes = 8 << 20

// listMember is the one member of the list.
const listMember = "receipts"

// ErrList reports a body that is not a list of receipts in its one form.
var ErrList = errors.New("not a list of receipts")

// ParseList reads the body of a drop's answer to GET /v1/receipts: at most
// MaxListBytes of UTF-8 holding one JSON object, and nothing but white space
// around it, with exactly the member "receipts", an array of strings that are
// each padded base64 (RFC 4648 section 4) with no other character. It returns
// the bytes of each string, in order. They are not verified: only Check says
// whether one is a receipt.
//
// Every error matches ErrList and holds nothing of the body.
func ParseList(body []byte) ([][]byte, error) {
	refuse := func(why string) ([][]byte, error) {
		return nil, fmt.Errorf("%s: %w", why, ErrList)
	}
	if len(body) > MaxListBytes {
		return refuse("too long")
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		return refuse("not one JSON text in UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	// is reports whether the next token is this one.
	is := func(want json.Token) bool {
		got, err := decoder.Token()
		return err == nil && got == want
	}
	if !is(json.Delim('{')) || !is(listMember) || !is(json.Delim('[')) {
		return refuse(`not an object that begins with the array "receipts"`)
	}
	// The list is made once, so that reading a long answer leaves no smaller
	// lists behind. A string that is not refused below is written with no
	// quotation mark inside it, and the member's name is one more string: a
	// body that is accepted has two marks for each element and two for the
	// name. A body that is refused may have more, and then the room is for no
	// more than half of its marks, as for the longest list of its size.
	list := make([][]byte, 0, max(bytes.Count(body, []byte{'"'})/2-1, 0))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return refuse("an element cannot be read")
		}
		text, ok := token.(string)
		if !ok {
			return refuse("an element is not a string")
		}
		item, err := base64.StdEncoding.DecodeString(text)
		// The decoder passes over line breaks and ignores unused bits, so
		// the string must be the very one that encoding the bytes gives.
		if err != nil || base64.StdEncoding.EncodeToString(item) != text {
			return refuse("an element is not padded base64")
		}
		list = append(list, item)
	}
	if !is(json.Delim(']')) || !is(json.Delim('}')) {
		return refuse(`more than the one member "receipts"`)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return refuse("something follows the object")
	}
	return list, nil
}
