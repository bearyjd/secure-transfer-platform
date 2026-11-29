package crypto_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// everyFormat is every letter as a verb, bare and with the flags that change
// how fmt writes a value.
func everyFormat() []string {
	var out []string
	for _, flag := range []string{"", "+", "#"} {
		for _, verb := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" {
			out = append(out, "%"+flag+string(verb))
		}
	}
	return out
}

// written is value under every format, and as a slog text handler logs it.
func written(value any) []string {
	var out []string
	for _, format := range everyFormat() {
		out = append(out, fmt.Sprintf(format, value))
	}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("synthetic", "value", value)
	return append(out, log.String())
}

// byteForms is every way fmt and package hex write the bytes of part, without
// the brackets or quotes around the whole.
func byteForms(part []byte) []string {
	lower := hex.EncodeToString(part)
	forms := []string{lower, strings.ToUpper(lower)}
	for _, format := range everyFormat() {
		// %T and %p say nothing about the bytes.
		if strings.HasSuffix(format, "T") || strings.HasSuffix(format, "p") {
			continue
		}
		text := fmt.Sprintf(format, part)
		if empty := fmt.Sprintf(format, []byte{}); empty != "" {
			text = strings.TrimSuffix(strings.TrimPrefix(text, empty[:len(empty)-1]), empty[len(empty)-1:])
		}
		forms = append(forms, text)
	}
	return forms
}

// secretForms is byteForms of each run of eight bytes of secret.
func secretForms(secret []byte) []string {
	const run = 8
	var forms []string
	for i := 0; i+run <= len(secret); i++ {
		forms = append(forms, byteForms(secret[i:i+run])...)
	}
	return forms
}

func found(text string, forms []string) string {
	for _, form := range forms {
		if strings.Contains(text, form) {
			return form
		}
	}
	return ""
}

// neverShows fails the test if any way of writing any of the values holds eight
// bytes of secret.
func neverShows(t *testing.T, secret []byte, values ...any) {
	t.Helper()
	forms := secretForms(secret)
	for i, value := range values {
		for _, text := range written(value) {
			if form := found(text, forms); form != "" {
				t.Errorf("value %d (%T) shows %q in %q", i, value, form, text)
				break
			}
		}
	}
}

// The control for neverShows: it does see bytes that fmt prints.
func TestSecretFormsAreSeen(t *testing.T) {
	secret := goldenSeed(t, "source-01 manifest-signing")
	forms := secretForms(secret)
	type bare struct{ b []byte }
	for _, value := range []any{bare{secret}, &bare{secret}, struct{ h bare }{bare{secret}}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%d", "%x", "%X", "%s", "%q", "%o", "%b", "%t"} {
			if text := fmt.Sprintf(format, value); found(text, forms) == "" {
				t.Errorf("%s: not seen in %q", format, text)
			}
		}
	}
	// A pointer below the top level is printed as an address, except under a
	// verb that does not fit it: then fmt prints what it points to.
	text := strings.Join(written(struct{ h *bare }{&bare{secret}}), "\n")
	if found(text, forms) == "" {
		t.Error("through a pointer: not seen under any format")
	}
}
