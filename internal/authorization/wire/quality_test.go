package wire_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// A string of indefinite length is refused, whatever is wrong inside it: no
// chunk, a chunk that is cut, a chunk of another type, a chunk that is
// indefinite itself, and a chunk with a reserved length.
func TestBadChunksOfAStringOfIndefiniteLength(t *testing.T) {
	t.Parallel()
	for label, hex := range map[string]string{
		"no chunk, no end":               "5f",
		"a text with no chunk":           "7f",
		"a chunk cut after its head":     "5f58",
		"a chunk with a reserved length": "5f5c",
		"a chunk of another type":        "5f6161ff",
		"an indefinite chunk":            "5f5fffff",
		"a text chunk cut":               "7f6261",
		"a byte chunk cut":               "5f4201",
	} {
		item, err := wire.Decode(unhex(t, hex), 64)
		if err == nil {
			t.Errorf("%s: decoded %v", label, item)
			continue
		}
		if _, ok := wire.CodeOf(err); !ok {
			t.Errorf("%s: %v carries no code", label, err)
		}
	}
}

func TestFixedBytes(t *testing.T) {
	t.Parallel()
	got, err := wire.FixedBytes([]byte{1, 2, 3}, 3)
	if err != nil || len(got) != 3 {
		t.Errorf("three bytes of three: %v, %v", got, err)
	}
	for label, value := range map[string]any{
		"too short": []byte{1, 2}, "too long": []byte{1, 2, 3, 4}, "a text": "abc", "an integer": uint64(3), "nothing": nil,
	} {
		got, err := wire.FixedBytes(value, 3)
		if code, ok := wire.CodeOf(err); !ok || code != wire.BadValue || got != nil {
			t.Errorf("%s: %v, %v", label, got, err)
		}
	}
}

// Refusef keeps a code, builds its message from the format and keeps what a
// %w verb wraps, whatever the format and the code are.
func FuzzRefusef(f *testing.F) {
	f.Add(string(wire.BadValue), "not a byte string of %d bytes")
	f.Add("", "%w")
	f.Add("X", "%!")
	f.Add(string(wire.Malformed), strings.Repeat("%s", 50))
	cause := errors.New("synthetic cause")
	f.Fuzz(func(t *testing.T, code, format string) {
		err := wire.Refusef(wire.Code(code), format, cause)
		if err == nil {
			t.Fatal("a refusal that is nil")
		}
		got, ok := wire.CodeOf(err)
		if !ok || string(got) != code {
			t.Fatalf("code %q, %t; want %q", got, ok, code)
		}
		if !strings.HasPrefix(err.Error(), code) {
			t.Fatalf("the message %q does not begin with the code %q", err.Error(), code)
		}
	})
}
