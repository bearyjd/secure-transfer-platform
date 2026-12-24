package wire

import (
	"fmt"
	"strings"
)

// Printable is text with every byte that is not printable ASCII written as
// \xNN, so that a name from a file system, which anyone who can write there
// chooses, cannot move a terminal's cursor, clear a line or begin a line of
// its own. A program applies it to every message it writes, wherever a name in
// it came from: the text of an error may hold a name as it is.
func Printable(text string) string {
	var out strings.Builder
	for i := range len(text) {
		if c := text[i]; c >= 0x20 && c < 0x7f {
			out.WriteByte(c)
		} else {
			fmt.Fprintf(&out, "\\x%02x", c)
		}
	}
	return out.String()
}
