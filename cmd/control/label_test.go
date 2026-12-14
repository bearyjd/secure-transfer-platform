package main

import (
	"bytes"
	"image"
	"image/png"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/printer"
)

// labelArguments are the flags of a good label to a new output file.
func (b *bench) labelArguments(id string, changes flags) []string {
	b.outputs++
	return arguments("label", map[string]string{
		"--appliance":   b.appliance,
		"--state":       b.state,
		"--transfer-id": id,
		"--out":         b.path("label-" + decimal(b.outputs) + ".png"),
	}, changes)
}

// label draws a label and returns the line and the file.
func (b *bench) label(id string, changes flags) (map[string]any, []byte) {
	b.t.Helper()
	args := b.labelArguments(id, changes)
	r := b.run(args)
	got := line(b.t, r, exitDone,
		"transfer_id", "route", "expires_at", "width_dots", "height_dots", "dots_per_inch")
	if r.stderr != "" || strings.Contains(r.stdout, "MARK") {
		b.t.Errorf("output holds more than the line: %q %q", r.stdout, r.stderr)
	}
	file, err := os.ReadFile(args[slices.Index(args, "--out")+1])
	if err != nil {
		b.t.Fatal(err)
	}
	return got, file
}

// scan reads the QR symbol of a label file. The symbol is looked for in the
// square the printer package draws it in, for the same record.
func scan(t *testing.T, file []byte, area image.Rectangle) []byte {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	part := image.NewGray(image.Rect(0, 0, area.Dx(), area.Dy()))
	for y := range area.Dy() {
		for x := range area.Dx() {
			part.Set(x, y, img.At(area.Min.X+x, area.Min.Y+y))
		}
	}
	bitmap, err := gozxing.NewBinaryBitmapFromImage(part)
	if err != nil {
		t.Fatal(err)
	}
	// PURE_BARCODE: one upright symbol and nothing else. It does not show that
	// a printed label scans (docs/requests/T-020.md item 3, open).
	read, err := qrcode.NewQRCodeReader().Decode(bitmap,
		map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := authorization.DecodeLabel(read.GetText())
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// The done line, through the program: what issue signed is drawn at 62 mm
// width, and the label's symbol reads back as those bytes, which a SOURCE
// accepts.
func TestIssueThenLabel(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"HIGH", "LOW"} {
		b := newBench(t)
		issuedLine, envelope := b.issue(flags{"--route": value(route)})
		id, ok := issuedLine["transfer_id"].(string)
		if !ok {
			t.Fatal(issuedLine)
		}
		before := b.tree()
		got, file := b.label(id, nil)

		config, err := loadConfig(b.appliance)
		if err != nil {
			t.Fatal(err)
		}
		want, err := printer.Render(envelope, config.issuers)
		if err != nil {
			t.Fatal(err)
		}
		size := want.Image().Bounds()
		if got["transfer_id"] != id || got["route"] != route || number(t, got, "expires_at") != now+3600 ||
			number(t, got, "width_dots") != 732 || number(t, got, "dots_per_inch") != 300 ||
			number(t, got, "height_dots") != uint64(size.Dy()) { //nolint:gosec // A picture's height is not negative.
			t.Errorf("the line says %v", got)
		}
		img, err := png.DecodeConfig(bytes.NewReader(file))
		if err != nil || img.Width != 732 || img.Height != size.Dy() {
			t.Errorf("%d by %d, %v", img.Width, img.Height, err)
		}
		scanned := scan(t, file, want.SymbolArea())
		if !bytes.Equal(scanned, envelope) {
			t.Fatal("the symbol does not carry the signed authorization")
		}
		if record, err := b.source(now).Verify(scanned); err != nil || record.TransferID.String() != id {
			t.Errorf("SOURCE: %v", err)
		}

		// A label is drawn again as often as asked, the same, and only the new
		// files appear.
		_, again := b.label(id, flags{"--now": value(decimal(now + 3599))})
		if !bytes.Equal(file, again) {
			t.Error("the second label differs")
		}
		after := b.tree()
		for path, holds := range before {
			if after[path] != holds {
				t.Errorf("label changed %s", path)
			}
		}
		if len(after) != len(before)+2 {
			t.Errorf("label made %d files", len(after)-len(before))
		}
	}
}

func TestLabelRefuses(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	got, envelope := b.issue(nil)
	id, ok := got["transfer_id"].(string)
	if !ok {
		t.Fatal(got)
	}
	file := b.write("a file", []byte("here already"))
	production := b.write("production.cbor", b.control("production"))
	otherKey := testKey(t, "other")
	rotated := b.write("rotated.cbor", record10(t, "control-01", "CONTROL", "test",
		[]entry{{purpose: "authorization-signing", public: otherKey.VerifyKey().Bytes()}}, nil))
	renamed := b.write("renamed.cbor", record10(t, "control-02", "CONTROL", "test",
		[]entry{{purpose: "authorization-signing", public: b.key.VerifyKey().Bytes()}}, nil))
	source := b.write("source.cbor", record10(t, "source-01", "SOURCE", "test", nil, nil))

	for code, cases := range map[string][]flags{
		"CONFIG_INVALID": {
			{"--appliance": value(b.path("missing"))},
			{"--appliance": value(source)},
			{"--appliance": value(file), "--state": value(b.path("missing"))},
		},
		"TEST_CLOCK_REFUSED": {
			{"--appliance": value(production), "--now": value(decimal(now))},
		},
		"PRODUCTION_LABEL_REFUSED": {
			{"--appliance": value(production)},
			{"--appliance": value(production), "--state": value(b.path("missing"))},
		},
		"STATE_UNAVAILABLE": {
			{"--state": value(b.path("missing"))},
			{"--state": value(file), "--transfer-id": value("x")},
		},
		"UNKNOWN_TRANSFER": {
			{"--transfer-id": value("")},
			{"--transfer-id": value("x")},
			{"--transfer-id": value(strings.ToUpper(id))},
			{"--transfer-id": value(strings.ReplaceAll(id, "-", ""))},
			{"--transfer-id": value(id + " ")},
			{"--transfer-id": value("../issued/" + id)},
			{"--transfer-id": value(id[:35] + flip(id[35:]))},
			{"--state": value(b.mkdir("empty state"))},
		},
		"STATE_INVALID": {
			{"--appliance": value(rotated)},
			{"--appliance": value(renamed)},
		},
		"NOT_YET_VALID": {
			{"--now": value(decimal(now - 1))},
			{"--now": value("0"), "--out": value(file)},
		},
		"EXPIRED": {
			{"--now": value(decimal(now + 3600))},
			{"--now": value("253402300799"), "--out": value(file)},
		},
		"OUTPUT_EXISTS": {
			{"--out": value(file)},
			{"--out": value(b.state)},
		},
	} {
		for _, changes := range cases {
			b.refused(b.labelArguments(id, changes), code)
		}
	}
	b.label(id, flags{"--now": value(decimal(now))})

	// The system clock decides without --now.
	for at, code := range map[int64]string{now - 1: "NOT_YET_VALID", now + 3600: "EXPIRED"} {
		r := runWith(b.labelArguments(id, nil), nil, func() time.Time { return time.Unix(at, 0) })
		if r.status != exitRefused || r.stdout != `{"code":"`+code+`"}`+"\n" {
			t.Errorf("%d: %+v", at, r)
		}
	}

	// A record that is not what was recorded gives no label.
	path := b.state + "/issued/" + id + ".authorization"
	for name, data := range map[string][]byte{
		"empty":               {},
		"cut off":             envelope[:len(envelope)-1],
		"a byte more":         append(bytes.Clone(envelope), 0),
		"over the limit":      make([]byte, authorization.Limit+1),
		"a signature changed": append(bytes.Clone(envelope[:len(envelope)-1]), envelope[len(envelope)-1]^1),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(name, err)
		}
		b.refused(b.labelArguments(id, nil), "STATE_INVALID")
	}
	// A good record under another transfer's name.
	second, secondEnvelope := b.issue(nil)
	if err := os.WriteFile(path, secondEnvelope, 0o600); err != nil {
		t.Fatal(err)
	}
	b.refused(b.labelArguments(id, nil), "STATE_INVALID")
	secondID, ok := second["transfer_id"].(string)
	if !ok {
		t.Fatal(second)
	}
	b.label(secondID, nil)
}

// flip is another hexadecimal digit than the one given.
func flip(digit string) string {
	if digit == "0" {
		return "1"
	}
	return "0"
}

func TestLabelFaults(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	got, _ := b.issue(nil)
	id, ok := got["transfer_id"].(string)
	if !ok {
		t.Fatal(got)
	}
	b.faulted(b.labelArguments(id, flags{"--out": value(b.path("missing/label.png"))}), nil, now)
	state := b.mkdir("odd state")
	if err := os.MkdirAll(state+"/issued/"+id+".authorization", 0o700); err != nil {
		t.Fatal(err)
	}
	b.faulted(b.labelArguments(id, flags{"--state": value(state)}), nil, now)
	// A label needs no random source.
	line(t, runWith(b.labelArguments(id, nil), nil, func() time.Time { return time.Unix(now, 0) }), exitDone,
		"transfer_id", "route", "expires_at", "width_dots", "height_dots", "dots_per_inch")
}

func TestLabelUsage(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	const id = "01890a5d-ac96-774b-bcce-b302099a8057"
	cases := [][]string{{"label"}}
	for _, name := range []string{"--appliance", "--state", "--transfer-id", "--out"} {
		cases = append(cases, b.labelArguments(id, flags{name: nil}))
	}
	for _, name := range []string{"--appliance", "--state", "--out"} {
		cases = append(cases, b.labelArguments(id, flags{name: value("")}))
	}
	for _, extra := range []flags{
		{"--signing-key": value(b.signingKey)},
		{"--route": value("HIGH")},
		{"--now": value("-1")},
	} {
		cases = append(cases, b.labelArguments(id, extra))
	}
	before := b.tree()
	for _, args := range cases {
		if r := b.run(args); r.status != exitUsage || r.stdout != "" {
			t.Errorf("%q: %+v", args, r)
		}
	}
	if len(before) != len(b.tree()) {
		t.Error("a usage error changed a file")
	}
}

func TestParseTransferID(t *testing.T) {
	t.Parallel()
	const good = "01890a5d-ac96-774b-bcce-b302099a8057"
	if id, ok := parseTransferID(good); !ok || id.String() != good {
		t.Fatalf("%s, %t", id, ok)
	}
	for _, text := range []string{
		"", good[:35], good + "0", strings.ToUpper(good),
		strings.ReplaceAll(good, "-", ""),
		"01890a5dac96-774b-bcce-b302099a8057--",
		"01890a5d-ac96-474b-bcce-b302099a8057", // version 4
		"01890a5d-ac96-774b-3cce-b302099a8057", // another variant
		"01890a5d-ac96-774b-bcce-b302099a805g",
		"../../../../../../etc/passwd/aaaaaaaa",
		"01890a5d-ac96-774b-bcce-b302099a80/7",
	} {
		if id, ok := parseTransferID(text); ok {
			t.Errorf("%q: %s", text, id)
		}
	}
}

// Only the one text of a UUIDv7 is read, and it holds no path separator.
func FuzzParseTransferID(f *testing.F) {
	f.Add("01890a5d-ac96-774b-bcce-b302099a8057")
	f.Add("../../x")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		id, ok := parseTransferID(text)
		if ok && (id.String() != text || strings.ContainsAny(text, "/.\x00") || len(text) != 36) {
			t.Fatalf("%q read as %s", text, id)
		}
	})
}
