package qr_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/qr"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// The limits of a label, as docs/requests/T-020.md item 2 proposes them. They
// are assumed, not measured. The tests state them here on their own and do not
// take them from the package they judge: TestLabelLimits compares the two.
const (
	quietModules   = 4   // blank modules on every side (ISO/IEC 18004)
	dotsPerInch    = 300 // the printer's assumed resolution
	printableDots  = 696 // its assumed printable width on a 62 mm label
	smallestModule = 5   // the smallest module assumed readable, in dots
	largestVersion = 28  // the largest QR version a label may have
)

// printed draws the symbol and its quiet zone as the printer would: black and
// white, with modules of dots by dots.
func printed(s qr.Symbol, dots int) *image.Gray {
	side := (s.Size() + 2*quietModules) * dots
	img := image.NewGray(image.Rect(0, 0, side, side))
	for y := range side {
		for x := range side {
			shade := color.Gray{Y: 0xff}
			if s.Dark(x/dots-quietModules, y/dots-quietModules) {
				shade.Y = 0
			}
			img.SetGray(x, y, shade)
		}
	}
	return img
}

// read decodes the picture of one symbol with the decoder of
// github.com/makiuchi-d/gozxing: it samples the modules, reads the format,
// corrects errors and reads the text. The picture holds the symbol upright and
// nothing else (PURE_BARCODE): this does not show that a symbol is found in a
// photograph, or that it scans reliably, which docs/PROTOCOL.md section 1
// leaves to T-020 and no test here shows (docs/requests/T-020.md).
func read(img image.Image) (text, level string, err error) {
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", "", err
	}
	result, err := qrcode.NewQRCodeReader().Decode(bitmap,
		map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil {
		return "", "", err
	}
	level, _ = result.GetResultMetadata()[gozxing.ResultMetadataType_ERROR_CORRECTION_LEVEL].(string)
	return result.GetText(), level, nil
}

// roundTrip prints the envelope as a label of the assumed printer and reads it
// back to bytes, checking the limits on the way.
func roundTrip(t testing.TB, label string, envelope []byte) qr.Symbol {
	t.Helper()
	symbol, err := qr.Encode(envelope)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	if symbol.Version() < 1 || symbol.Version() > largestVersion || symbol.Size() != 17+4*symbol.Version() {
		t.Fatalf("%s: version %d, size %d", label, symbol.Version(), symbol.Size())
	}
	dots, err := symbol.ModuleDots(printableDots)
	if err != nil || dots < smallestModule {
		t.Fatalf("%s: %d dots a module, %v", label, dots, err)
	}
	if want := printableDots / (symbol.Size() + 2*quietModules); dots != want {
		t.Fatalf("%s: %d dots a module, want the largest that fits, %d", label, dots, want)
	}
	for _, d := range slices.Compact([]int{smallestModule, dots}) {
		img := printed(symbol, d)
		if img.Bounds().Dx() > printableDots {
			t.Fatalf("%s: %d dots wide", label, img.Bounds().Dx())
		}
		text, level, err := read(img)
		if err != nil {
			t.Fatalf("%s: version %d at %d dots: %v", label, symbol.Version(), d, err)
		}
		if level != "M" {
			t.Fatalf("%s: error correction level %q", label, level)
		}
		got, err := authorization.DecodeLabel(text)
		if err != nil || !bytes.Equal(got, envelope) {
			t.Fatalf("%s: read %q, %v", label, text, err)
		}
	}
	return symbol
}

// longest is the largest authorization the contract's fields allow.
func longest() authorization.Authorization {
	a := authztest.Authorization(wire.MaxTime-1, wire.MaxTime)
	long := strings.Repeat("x", wire.MaxTextBytes)
	a.Provenance.Who, a.Provenance.What, a.Provenance.Where, a.Provenance.Why = long, long, long, long
	a.Provenance.When = wire.MaxTime
	a.Issuer, a.Operator = "c"+long[:31], long[:32]
	return a
}

// The done line of T-020: a signed authorization goes through a real QR encoder
// and decoder, within the assumed limits of the label, and is then accepted.
func TestSignedAuthorizationRoundTrip(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	now := time.Unix(1_700_000_000, 0)
	made, err := authorization.New(authorization.Request{
		Issuer: "control-01", Route: authorization.Low, Lifetime: time.Hour,
		Provenance: authztest.Authorization(0, 1).Provenance,
	}, now, authztest.Random(t, "round trip"))
	if err != nil {
		t.Fatal(err)
	}
	short := authztest.Authorization(0, wire.MaxTime)
	short.Operator, short.Provenance.Who, short.Provenance.What = "", "a", "b"
	short.Provenance.Where, short.Provenance.Why = "c", "d"
	unicode := authztest.Authorization(1_700_000_000, 1_700_000_060)
	unicode.Provenance.Where = strings.Repeat("\U0001f512", 32)
	for label, a := range map[string]authorization.Authorization{
		"a new one": made, "a short one": short, "the longest": longest(), "not ASCII": unicode,
	} {
		envelope := authztest.Sign(t, a, key)
		symbol := roundTrip(t, label, envelope)
		t.Logf("%s: %d bytes, version %d", label, len(envelope), symbol.Version())
		verifier, err := authorization.NewVerifier(authztest.Source(t, "test", a.Issuer, key),
			authorization.Clock{Now: func() time.Time { return time.Unix(int64(a.IssuedAt), 0) }, Test: true}) //nolint:gosec // At most the contract's largest time.
		if err != nil {
			t.Fatal(err)
		}
		text, _, err := read(printed(symbol, smallestModule))
		if err != nil {
			t.Fatal(err)
		}
		scanned, err := authorization.DecodeLabel(text)
		if err != nil {
			t.Fatal(err)
		}
		record, err := verifier.Verify(scanned)
		if err != nil || record.Authorization != a {
			t.Errorf("%s: %+v, %v", label, record.Authorization, err)
		}
	}
}

func TestGoldenVectorsRoundTrip(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../tests/fixtures/vectors/authorization.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Valid []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"valid"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Valid) < 3 {
		t.Fatalf("%d valid vectors", len(file.Valid))
	}
	for _, v := range file.Valid {
		envelope, err := hex.DecodeString(v.Hex)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, v.Name, envelope)
	}
}

// The numbers "within scanner limits" rests on. Each is provisional
// (docs/requests/T-020.md item 2): a change to one is a change to that
// proposal, and has to be made here on purpose as well.
func TestLabelLimits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"QuietZone", qr.QuietZone, quietModules},
		{"PrinterDotsPerInch", qr.PrinterDotsPerInch, dotsPerInch},
		{"PrintableDots", qr.PrintableDots, printableDots},
		{"MinModuleDots", qr.MinModuleDots, smallestModule},
		{"MaxVersion", qr.MaxVersion, largestVersion},
		{"authorization.Limit", authorization.Limit, 1024},
	} {
		if c.got != c.want {
			t.Errorf("%s is %d, want %d", c.name, c.got, c.want)
		}
	}
	// The edges of ModuleDots, in dots. With 4 blank modules on every side, the
	// smallest symbol (version 1) is 29 modules wide and the largest allowed
	// (version 28) 137, which at 5 dots a module is 685 dots.
	for _, c := range []struct {
		name                             string
		bytes, version, narrowest, onTop int
	}{
		{"the smallest", 1, 1, 145, 24},
		{"the largest", 1024, 28, 685, 5},
	} {
		symbol, err := qr.Encode(make([]byte, c.bytes))
		if err != nil || symbol.Version() != c.version {
			t.Fatalf("%s: version %d, want %d, %v", c.name, symbol.Version(), c.version, err)
		}
		if dots, err := symbol.ModuleDots(c.narrowest); err != nil || dots != 5 {
			t.Errorf("%s in %d dots: %d dots a module, %v", c.name, c.narrowest, dots, err)
		}
		if dots, err := symbol.ModuleDots(c.narrowest - 1); err == nil || dots != 0 {
			t.Errorf("%s in %d dots: %d dots a module, %v", c.name, c.narrowest-1, dots, err)
		}
		if dots, err := symbol.ModuleDots(696); err != nil || dots != c.onTop {
			t.Errorf("%s on the label: %d dots a module, want %d, %v", c.name, dots, c.onTop, err)
		}
	}
}

// Every size up to the contract's limit fits the label: the version depends on
// the length of the label text alone, never falls as it grows, and at the limit
// is MaxVersion. A sample of sizes is read back; the contents come from a fixed
// seed.
func TestSizesFit(t *testing.T) {
	t.Parallel()
	random := authztest.Random(t, "symbols")
	previous := 0
	for _, n := range []int{1, 2, 16, 64, 128, 256, 384, 512, 640, 753, 896, 1023, authorization.Limit} {
		envelope := make([]byte, n)
		if _, err := random.Read(envelope); err != nil {
			t.Fatal(err)
		}
		version := roundTrip(t, "random bytes", envelope).Version()
		if version < previous {
			t.Fatalf("%d bytes: version %d after %d", n, version, previous)
		}
		previous = version
		// Other contents of the same length give the same version.
		if other, err := qr.Encode(make([]byte, n)); err != nil || other.Version() != version {
			t.Fatalf("%d zero bytes: version %d, not %d, %v", n, other.Version(), version, err)
		}
	}
	// The largest envelope needs exactly the largest version allowed, so
	// MaxVersion is not slack. The printable width has some to spare there
	// (TestLabelLimits).
	if previous != largestVersion {
		t.Errorf("%d bytes make version %d, want %d", authorization.Limit, previous, largestVersion)
	}
}

// Level M corrects a blot, and a symbol damaged beyond that is an error, not
// other bytes.
func TestDamage(t *testing.T) {
	t.Parallel()
	envelope := authztest.Sign(t, longest(), authztest.Key(t, "control"))
	symbol, err := qr.Encode(envelope)
	if err != nil {
		t.Fatal(err)
	}
	const dots = smallestModule
	blot := func(modules int) *image.Gray {
		img := printed(symbol, dots)
		from := (quietModules + (symbol.Size()-modules)/2) * dots
		for y := from; y < from+modules*dots; y++ {
			for x := from; x < from+modules*dots; x++ {
				img.SetGray(x, y, color.Gray{Y: 0})
			}
		}
		return img
	}
	// About a twentieth of the symbol.
	text, _, err := read(blot(symbol.Size() * 2 / 9))
	if err != nil {
		t.Fatalf("a small blot: %v", err)
	}
	if got, err := authorization.DecodeLabel(text); err != nil || !bytes.Equal(got, envelope) {
		t.Errorf("a small blot: %q, %v", text, err)
	}
	// About half of it.
	if text, _, err := read(blot(symbol.Size() * 7 / 10)); err == nil {
		t.Errorf("a large blot was read as %q", text)
	}
}

func TestEncodeRefusals(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, authorization.Limit + 1, 1 << 16} {
		symbol, err := qr.Encode(make([]byte, n))
		if err == nil || symbol.Size() != 0 || symbol.Version() != 0 {
			t.Errorf("%d bytes: version %d, %v", n, symbol.Version(), err)
		}
	}
}

func TestSymbol(t *testing.T) {
	t.Parallel()
	symbol, err := qr.Encode([]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	// The finder pattern in the corner, and nothing outside the symbol.
	for i := range 7 {
		if !symbol.Dark(i, 0) || !symbol.Dark(0, i) {
			t.Errorf("no finder pattern at %d", i)
		}
	}
	if symbol.Dark(1, 1) || !symbol.Dark(2, 2) {
		t.Error("the finder pattern is wrong inside")
	}
	n := symbol.Size()
	for _, p := range [][2]int{{-1, 0}, {0, -1}, {n, 0}, {0, n}, {-4, -4}, {n + 3, 0}} {
		if symbol.Dark(p[0], p[1]) {
			t.Errorf("dark outside the symbol at %v", p)
		}
	}
	for _, narrow := range []int{0, -1000} {
		if dots, err := symbol.ModuleDots(narrow); err == nil || dots != 0 {
			t.Errorf("%d dots wide: %d, %v", narrow, dots, err)
		}
	}
	var empty qr.Symbol
	if empty.Dark(0, 0) || empty.Size() != 0 {
		t.Error("the zero symbol is not empty")
	}
	if _, err := empty.ModuleDots(printableDots); err == nil {
		t.Error("the zero symbol can be printed")
	}
}

// FuzzEncode: every envelope a symbol is made of is read back from it.
func FuzzEncode(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0})
	f.Add(bytes.Repeat([]byte{0xff}, authorization.Limit))
	f.Add(make([]byte, authorization.Limit+1))
	f.Fuzz(func(t *testing.T, envelope []byte) {
		if len(envelope) == 0 || len(envelope) > authorization.Limit {
			if _, err := qr.Encode(envelope); err == nil {
				t.Fatalf("made a symbol of %d bytes", len(envelope))
			}
			return
		}
		roundTrip(t, "fuzz", envelope)
	})
}
