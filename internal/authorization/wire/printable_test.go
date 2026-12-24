package wire_test

import (
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

func TestPrintable(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"":                       "",
		" plain ~ \"text\" \\":   " plain ~ \"text\" \\",
		"a\x1b[2J\nsource: ok":   `a\x1b[2J\x0asource: ok`,
		"\x00\x1f\x7f\x80\xff\r": `\x00\x1f\x7f\x80\xff\x0d`,
		"é":                      `\xc3\xa9`,
	} {
		if got := wire.Printable(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Nothing but printable ASCII comes out, and text that is that already is not
// changed.
func FuzzPrintable(f *testing.F) {
	f.Add("a plain text")
	f.Add("a\x1b[2K\nFORGED")
	f.Add("\xff\x7f")
	f.Fuzz(func(t *testing.T, text string) {
		special := func(r rune) bool { return r < 0x20 || r > 0x7e }
		got := wire.Printable(text)
		if strings.ContainsFunc(got, special) {
			t.Fatalf("%q came out as %q", text, got)
		}
		if !strings.ContainsFunc(text, special) && got != text {
			t.Fatalf("%q was changed to %q", text, got)
		}
	})
}
