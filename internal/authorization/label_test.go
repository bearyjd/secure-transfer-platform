package authorization_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
)

func TestLabelText(t *testing.T) {
	t.Parallel()
	// RFC 4648 section 10, without the padding.
	for plain, encoded := range map[string]string{
		"f": "MY", "fo": "MZXQ", "foo": "MZXW6", "foob": "MZXW6YQ", "fooba": "MZXW6YTB", "foobar": "MZXW6YTBOI",
	} {
		text, err := authorization.EncodeLabel([]byte(plain))
		if err != nil || text != "STP1"+encoded {
			t.Errorf("%q: %q, %v", plain, text, err)
		}
		got, err := authorization.DecodeLabel("STP1" + encoded)
		if err != nil || string(got) != plain {
			t.Errorf("%q: %q, %v", encoded, got, err)
		}
	}
}

func TestLabelEveryLength(t *testing.T) {
	t.Parallel()
	random := authztest.Random(t, "labels")
	longest := 0
	for n := 1; n <= authorization.Limit; n++ {
		envelope := make([]byte, n)
		if _, err := random.Read(envelope); err != nil {
			t.Fatal(err)
		}
		text, err := authorization.EncodeLabel(envelope)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		body, ok := strings.CutPrefix(text, authorization.LabelPrefix)
		if !ok || strings.Trim(body, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			t.Fatalf("%d bytes: %q", n, text)
		}
		longest = max(longest, len(text))
		got, err := authorization.DecodeLabel(text)
		if err != nil || !bytes.Equal(got, envelope) {
			t.Fatalf("%d bytes: %x, %v", n, got, err)
		}
	}
	if longest != authorization.LabelTextLimit || authorization.LabelTextLimit != 1643 {
		t.Errorf("the longest text has %d characters; LabelTextLimit is %d", longest, authorization.LabelTextLimit)
	}
}

func TestEncodeLabelRefusals(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, authorization.Limit + 1} {
		if text, err := authorization.EncodeLabel(make([]byte, n)); !errors.Is(err, authorization.ErrLabel) || text != "" {
			t.Errorf("%d bytes: %q, %v", n, text, err)
		}
	}
}

func TestDecodeLabelRefusals(t *testing.T) {
	t.Parallel()
	good, err := authorization.EncodeLabel([]byte("synthetic envelope"))
	if err != nil {
		t.Fatal(err)
	}
	body := good[len(authorization.LabelPrefix):]
	longest, err := authorization.EncodeLabel(make([]byte, authorization.Limit))
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{
		"nothing": "", "the prefix alone": "STP1", "no prefix": body, "another version": "STP2" + body,
		"a lower prefix": "stp1" + body, "lower case": strings.ToLower(good),
		"one lower letter": good[:len(good)-1] + strings.ToLower(good[len(good)-1:]),
		"a space before":   " " + good, "a space after": good + " ", "a newline after": good + "\n",
		"a return after": good + "\r", "both after": good + "\r\n", "a newline inside": good[:10] + "\n" + good[10:],
		"a tab inside": good[:10] + "\t" + good[10:], "padding": good + "=", "a digit 1": good[:len(good)-1] + "1",
		"a digit 0": good[:len(good)-1] + "0", "a symbol": good[:len(good)-1] + "-", "the prefix twice": "STP1" + good,
		"the text twice": good + good, "one character more": good + "A", "an impossible length": "STP1A",
		"unused bits set": "STP1MZ", "longer than any label": longest + "A", "very long": "STP1" + strings.Repeat("A", 1<<20),
		"not ASCII": good[:10] + "é" + good[12:],
	}
	for label, text := range refused {
		got, err := authorization.DecodeLabel(text)
		if !errors.Is(err, authorization.ErrLabel) || got != nil {
			t.Errorf("%s: %x, %v", label, got, err)
		}
	}
	// "MY" is one byte; the other texts that decode to it differ in bits that
	// are not used.
	if _, err := authorization.DecodeLabel("STP1MY"); err != nil {
		t.Errorf("the canonical text: %v", err)
	}
	if _, err := authorization.DecodeLabel(longest); err != nil {
		t.Errorf("the longest label: %v", err)
	}
}

// FuzzDecodeLabel: whatever is accepted is the one text of the bytes returned.
func FuzzDecodeLabel(f *testing.F) {
	for _, text := range []string{"", "STP1", "STP1MY", "STP1MZ", "STP1MY\n", "stp1my", "STP1MZXW6YTBOI======"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		envelope, err := authorization.DecodeLabel(text)
		if err != nil {
			if !errors.Is(err, authorization.ErrLabel) || envelope != nil {
				t.Fatalf("%q: %x, %v", text, envelope, err)
			}
			return
		}
		again, err := authorization.EncodeLabel(envelope)
		if err != nil || again != text || len(envelope) == 0 || len(envelope) > authorization.Limit {
			t.Fatalf("accepted %q as %x, whose text is %q (%v)", text, envelope, again, err)
		}
	})
}

// FuzzEncodeLabel: every envelope that can be carried comes back.
func FuzzEncodeLabel(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0xd2})
	f.Add(make([]byte, authorization.Limit+1))
	f.Fuzz(func(t *testing.T, envelope []byte) {
		text, err := authorization.EncodeLabel(envelope)
		if (err == nil) != (len(envelope) > 0 && len(envelope) <= authorization.Limit) {
			t.Fatalf("%d bytes: %v", len(envelope), err)
		}
		if err != nil {
			return
		}
		got, err := authorization.DecodeLabel(text)
		if err != nil || !bytes.Equal(got, envelope) {
			t.Fatalf("%x: %x, %v", envelope, got, err)
		}
	})
}
