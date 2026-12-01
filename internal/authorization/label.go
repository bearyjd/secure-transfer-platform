package authorization

import (
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

// The text a label's QR symbol carries (provisional, docs/requests/T-020.md):
// LabelPrefix followed by the signed authorization in the base32 of RFC 4648
// section 6, upper case and without padding. Only A to Z and 2 to 7 occur, so a
// symbol holds the text in QR's alphanumeric mode, and a scanner that types
// what it read as a keyboard sends only letters and digits.
const (
	// LabelPrefix begins every label text and names this form.
	LabelPrefix = "STP1"
	// LabelTextLimit is the length of the longest label text: that of a signed
	// authorization of Limit bytes.
	LabelTextLimit = len(LabelPrefix) + (Limit*8+4)/5
)

// ErrLabel reports text that is not a label text, or bytes none can carry.
var ErrLabel = errors.New("not a transfer authorization label")

func labelEncoding() *base32.Encoding { return base32.StdEncoding.WithPadding(base32.NoPadding) }

// EncodeLabel returns the label text that carries the bytes of a signed
// authorization, which must be 1 to Limit bytes. It does not look at what they
// say.
func EncodeLabel(envelope []byte) (string, error) {
	if len(envelope) == 0 || len(envelope) > Limit {
		return "", fmt.Errorf("encode label: %d bytes, want 1 to %d: %w", len(envelope), Limit, ErrLabel)
	}
	return LabelPrefix + labelEncoding().EncodeToString(envelope), nil
}

// DecodeLabel returns the bytes a label text carries. The text must be exactly
// what EncodeLabel returns for them: another prefix, a lower-case letter, a
// space, a line end, padding, or unused bits that are not zero are all refused,
// and nothing is repaired. A caller removes whatever its scanner is set to send
// around the text before it calls.
//
// The bytes are not verified. Only a Verifier says whether they are an
// authorization to act on.
func DecodeLabel(text string) ([]byte, error) {
	if len(text) > LabelTextLimit {
		return nil, fmt.Errorf("decode label: longer than %d characters: %w", LabelTextLimit, ErrLabel)
	}
	body, ok := strings.CutPrefix(text, LabelPrefix)
	if !ok {
		return nil, fmt.Errorf("decode label: no %s prefix: %w", LabelPrefix, ErrLabel)
	}
	envelope, err := labelEncoding().DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("decode label: not base32: %w", ErrLabel)
	}
	// The decoder skips line ends and ignores unused bits: only the one text
	// that encodes these bytes is accepted.
	if again, err := EncodeLabel(envelope); err != nil || again != text {
		return nil, fmt.Errorf("decode label: not the encoding of its bytes: %w", ErrLabel)
	}
	return envelope, nil
}
