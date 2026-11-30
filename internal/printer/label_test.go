package printer

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/qr"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

// The label as docs/requests/T-060.md proposes it. The numbers are assumed, not
// measured on a printer. The tests state them here on their own, so that a
// change to one in the package shows.
const (
	imageWidth     = 732 // 62 mm at 300 dots per inch, rounded down
	printableFrom  = 18  // the 696 printable dots, centred
	printableTo    = 714
	smallestModule = 5
	quietModules   = 4
)

// testRandom returns bytes that depend only on the label, so that a test draws
// the same pictures in every run. The keys made from it are development keys
// that anyone can compute.
func testRandom(t testing.TB, label string) *rand.ChaCha8 {
	t.Helper()
	seed, err := crypto.Sum([]byte("printer test: " + label))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return rand.NewChaCha8(seed)
}

func testKey(t testing.TB, label string) crypto.SigningKey {
	t.Helper()
	key, err := crypto.GenerateSigningKey(testRandom(t, "key "+label))
	if err != nil {
		t.Fatalf("make a key: %v", err)
	}
	return key
}

func trusting(t testing.TB, appliance string, key crypto.SigningKey) wire.KeySet {
	t.Helper()
	set, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: appliance, Key: key.VerifyKey()}})
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

// made is an authorization, its signed record and who is trusted for it.
type made struct {
	name     string
	a        authorization.Authorization
	envelope []byte
	issuers  wire.KeySet
}

func sign(t testing.TB, name string, a authorization.Authorization) made {
	t.Helper()
	key := testKey(t, a.Issuer)
	envelope, err := authorization.Sign(a, key)
	if err != nil {
		t.Fatalf("%s: sign: %v", name, err)
	}
	return made{name: name, a: a, envelope: envelope, issuers: trusting(t, a.Issuer, key)}
}

func ordinary(t testing.TB, route authorization.Route) authorization.Authorization {
	t.Helper()
	a, err := authorization.New(authorization.Request{
		Issuer: "control-01", Operator: "operator.one", Route: route, Lifetime: time.Hour,
		Provenance: provenance.Provenance{
			Who: "Synthetic Person", What: "synthetic sample set", When: 1_790_000_000,
			Where: "test bench", Why: "unit test",
		},
	}, time.Unix(1_790_000_100, 0), testRandom(t, "id "+string(route)))
	if err != nil {
		t.Fatalf("new authorization: %v", err)
	}
	return a
}

// samples covers both routes, the shortest and longest records the fields
// allow, text outside ASCII, and every character an issuer can hold.
func samples(t testing.TB) []made {
	t.Helper()
	short := ordinary(t, authorization.Low)
	short.Issuer, short.Operator = "c", ""
	short.Provenance = provenance.Provenance{Who: "a", What: "b", Where: "c", Why: "d"}
	short.IssuedAt, short.ExpiresAt = 0, 1

	long := ordinary(t, authorization.High)
	text := strings.Repeat("W", wire.MaxTextBytes)
	long.Issuer, long.Operator = "w"+strings.Repeat("m", 31), strings.Repeat("o", 32)
	long.Provenance = provenance.Provenance{Who: text, What: text, When: wire.MaxTime, Where: text, Why: text}
	long.IssuedAt, long.ExpiresAt = wire.MaxTime-1, wire.MaxTime

	unicode := ordinary(t, authorization.High)
	unicode.Provenance.Where = strings.Repeat("\U0001f512", 32)

	first := ordinary(t, authorization.Low)
	first.Issuer = "abcdefghijklmnopqrstuvwxyz012345"
	second := ordinary(t, authorization.High)
	second.Issuer = "z-6789-gjpqy"

	return []made{
		sign(t, "ordinary HIGH", ordinary(t, authorization.High)),
		sign(t, "ordinary LOW", ordinary(t, authorization.Low)),
		sign(t, "shortest", short),
		sign(t, "longest", long),
		sign(t, "not ASCII", unicode),
		sign(t, "letters and digits", first),
		sign(t, "descenders", second),
	}
}

func render(t testing.TB, m made) Label {
	t.Helper()
	l, err := Render(m.envelope, m.issuers)
	if err != nil {
		t.Fatalf("%s: %v", m.name, err)
	}
	return l
}

// opened is the picture as read back from the label's PNG file: every dot of it
// white or black.
func opened(t testing.TB, l Label) *image.Paletted {
	t.Helper()
	file, err := l.PNG()
	if err != nil {
		t.Fatalf("PNG: %v", err)
	}
	decoded, err := png.Decode(bytes.NewReader(file))
	if err != nil {
		t.Fatalf("decode the PNG file: %v", err)
	}
	img, ok := decoded.(*image.Paletted)
	if !ok || len(img.Palette) != 2 ||
		color.GrayModel.Convert(img.Palette[0]) != (color.Gray{Y: 0xff}) ||
		color.GrayModel.Convert(img.Palette[1]) != (color.Gray{}) {
		t.Fatalf("the file is not a picture in white and black: %T", decoded)
	}
	// The two colours are the only ones a dot may name.
	for _, index := range img.Pix {
		if index > 1 {
			t.Fatalf("a dot names colour %d", index)
		}
	}
	return img
}

// dark reports whether a dot of an opened picture is black.
func dark(img *image.Paletted, x, y int) bool { return img.ColorIndexAt(x, y) == 1 }

// scan decodes the part of the picture in area with the decoder of
// github.com/makiuchi-d/gozxing, told that the part holds one upright symbol and
// nothing else (PURE_BARCODE). It does not show that a scanner finds the symbol
// on a printed label (docs/requests/T-020.md item 3, open).
func scan(t testing.TB, img image.Image, area image.Rectangle) (text, level string) {
	t.Helper()
	part := image.NewGray(image.Rect(0, 0, area.Dx(), area.Dy()))
	draw.Draw(part, part.Bounds(), img, area.Min, draw.Src)
	bitmap, err := gozxing.NewBinaryBitmapFromImage(part)
	if err != nil {
		t.Fatalf("bitmap: %v", err)
	}
	result, err := qrcode.NewQRCodeReader().Decode(bitmap,
		map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil {
		t.Fatalf("read the symbol: %v", err)
	}
	level, _ = result.GetResultMetadata()[gozxing.ResultMetadataType_ERROR_CORRECTION_LEVEL].(string)
	return result.GetText(), level
}

// The done line of T-060: a label image is produced at 62 mm width whose QR
// decodes to the signed authorization.
func TestLabelSymbolDecodesToTheSignedAuthorization(t *testing.T) {
	t.Parallel()
	for _, m := range samples(t) {
		l := render(t, m)
		img := opened(t, l)
		if got := img.Bounds(); got.Min != (image.Point{}) || got.Dx() != imageWidth {
			t.Fatalf("%s: the picture is %v, want %d dots wide", m.name, got, imageWidth)
		}
		text, level := scan(t, img, l.SymbolArea())
		if level != "M" {
			t.Errorf("%s: error correction level %q", m.name, level)
		}
		envelope, err := authorization.DecodeLabel(text)
		if err != nil || !bytes.Equal(envelope, m.envelope) {
			t.Fatalf("%s: the symbol reads %q, %v", m.name, text, err)
		}
		record, err := authorization.VerifyRecord(envelope, m.issuers)
		if err != nil || record.Authorization != m.a || l.Record().Authorization != m.a || l.Record().Digest != record.Digest {
			t.Errorf("%s: %+v, %v", m.name, record.Authorization, err)
		}
	}
}

// The symbol on the label is, module for module, the symbol of T-020 at a whole
// number of dots, with its quiet zone clear and inside the printable width.
func TestLabelSymbolGeometry(t *testing.T) {
	t.Parallel()
	for _, m := range samples(t) {
		l := render(t, m)
		img := opened(t, l)
		symbol, err := qr.Encode(m.envelope)
		if err != nil {
			t.Fatal(err)
		}
		module, area := l.ModuleDots(), l.SymbolArea()
		modules := symbol.Size() + 2*quietModules
		if module < smallestModule || module != (printableTo-printableFrom)/modules {
			t.Errorf("%s: %d dots a module for %d modules", m.name, module, modules)
		}
		if area.Dx() != modules*module || area.Dy() != area.Dx() {
			t.Fatalf("%s: the symbol area is %v", m.name, area)
		}
		if area.Min.X < printableFrom || area.Max.X > printableTo || !area.In(img.Bounds()) {
			t.Fatalf("%s: the symbol area %v leaves the printable width", m.name, area)
		}
		if left, right := area.Min.X-printableFrom, printableTo-area.Max.X; right-left < 0 || right-left > 1 {
			t.Errorf("%s: the symbol is not centred: %d and %d", m.name, left, right)
		}
		want := make([]byte, area.Dx())
		for y := area.Min.Y; y < area.Max.Y; y++ {
			row := (y-area.Min.Y)/module - quietModules
			for x := range want {
				want[x] = 0
				if symbol.Dark(x/module-quietModules, row) {
					want[x] = 1
				}
			}
			start := img.PixOffset(area.Min.X, y)
			if got := img.Pix[start : start+area.Dx()]; !bytes.Equal(got, want) {
				t.Fatalf("%s: the dots of line %d differ from row %d of the symbol", m.name, y, row)
			}
		}
	}
}

// The file says it is 300 dots per inch, so that at its own size it is 62 mm
// wide.
func TestPNGStatesThePhysicalWidth(t *testing.T) {
	t.Parallel()
	l := render(t, samples(t)[0])
	file, err := l.PNG()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(file, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatal("not a PNG file")
	}
	var kinds []string
	var width, across, down uint32
	var unit byte
	for rest := file[8:]; len(rest) > 0; {
		if len(rest) < 12 {
			t.Fatal("a chunk is cut off")
		}
		length := binary.BigEndian.Uint32(rest)
		if int64(length) > int64(len(rest)-12) {
			t.Fatal("a chunk is longer than the file")
		}
		kind, data := string(rest[4:8]), rest[8:8+length]
		if sum := binary.BigEndian.Uint32(rest[8+length:]); sum != crc32.ChecksumIEEE(rest[4:8+length]) {
			t.Fatalf("the checksum of %s is wrong", kind)
		}
		kinds = append(kinds, kind)
		switch kind {
		case "IHDR":
			width = binary.BigEndian.Uint32(data)
		case "pHYs":
			if len(data) != 9 {
				t.Fatalf("pHYs of %d bytes", len(data))
			}
			across, down, unit = binary.BigEndian.Uint32(data), binary.BigEndian.Uint32(data[4:]), data[8]
		}
		rest = rest[12+length:]
	}
	if len(kinds) < 4 || kinds[0] != "IHDR" || kinds[1] != "pHYs" || kinds[len(kinds)-1] != "IEND" {
		t.Fatalf("chunks %v", kinds)
	}
	if slices.Index(kinds[2:], "pHYs") >= 0 {
		t.Fatal("two pHYs chunks")
	}
	if unit != 1 || across != 11811 || down != 11811 {
		t.Fatalf("resolution %d by %d, unit %d", across, down, unit)
	}
	millimetres := float64(width) / float64(across) * 1000
	if math.Abs(millimetres-62) > 0.1 {
		t.Errorf("the picture is %.3f mm wide", millimetres)
	}
	if TapeMillimetres != 62 || DotsPerInch != 300 || WidthDots != imageWidth || PrintableDots != printableTo-printableFrom || Margin != printableFrom {
		t.Error("a size constant differs from the proposal")
	}
}

// read reads back the characters of a line from the picture, by the font,
// looking at the first height rows of each character.
func read(t testing.TB, img *image.Paletted, line textLine, height int) string {
	t.Helper()
	var text strings.Builder
	for i := range len(line.text) {
		var found []rune
		for r := rune(' '); r < 0x7f; r++ {
			rows, ok := glyph(r)
			if !ok {
				continue
			}
			same := true
			for y := 0; y < height*line.scale && same; y++ {
				for x := 0; x < advance*line.scale && same; x++ {
					column, row := x/line.scale, y/line.scale
					want := row < len(rows) && column < glyphWidth && rows[row][column] == '#'
					// A dot of the character has the line's ink, any other the
					// opposite.
					px, py := line.x+i*advance*line.scale+x, line.y+y
					same = dark(img, px, py) == (want == (line.ink == black))
				}
			}
			if same {
				found = append(found, r)
			}
		}
		if len(found) != 1 {
			t.Fatalf("character %d of %q reads as %q", i, line.text, string(found))
		}
		text.WriteRune(found[0])
	}
	return text.String()
}

// The text on a label is the route, the marking and the record's id, issuer and
// times, and nothing else is drawn: in particular none of the five Ws and not
// the operator.
func TestLabelText(t *testing.T) {
	t.Parallel()
	utc := func(seconds uint64) string {
		return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339) //nolint:gosec // At most the contract's largest time.
	}
	for _, m := range samples(t) {
		l := render(t, m)
		img := opened(t, l)
		want := []string{
			string(m.a.Route),
			"SYNTHETIC DATA ONLY",
			m.a.TransferID.String(),
			"BY " + m.a.Issuer,
			"ISSUED " + utc(m.a.IssuedAt),
			"EXPIRES " + utc(m.a.ExpiresAt),
		}
		if len(l.lines) != len(want) {
			t.Fatalf("%s: %d lines", m.name, len(l.lines))
		}
		banner := image.Rect(printableFrom, 8, printableTo, 8+90)
		allowed := []image.Rectangle{banner, l.SymbolArea()}
		for i, line := range l.lines {
			// Below the capitals of the route lies the edge of the banner.
			height := glyphHeight
			if i == 0 {
				height = capHeight
			}
			if got := read(t, img, line, height); got != want[i] {
				t.Errorf("%s: line %d reads %q, want %q", m.name, i, got, want[i])
			}
			box := image.Rect(line.x, line.y,
				line.x+(len(line.text)*advance-1)*line.scale, line.y+glyphHeight*line.scale)
			if i == 0 {
				box.Max.Y = line.y + capHeight*line.scale
				if !box.In(banner.Inset(6)) {
					t.Errorf("%s: the route %v is not inside the banner", m.name, box)
				}
				continue
			}
			if box.Min.X < printableFrom || box.Max.X > printableTo || !box.In(img.Bounds()) {
				t.Errorf("%s: line %d at %v leaves the label", m.name, i, box)
			}
			for _, other := range allowed {
				if box.Overlaps(other) {
					t.Errorf("%s: line %d at %v overlaps %v", m.name, i, box, other)
				}
			}
			allowed = append(allowed, box)
		}
		// With everything that may be drawn painted out, the picture is blank.
		for _, area := range allowed {
			draw.Draw(img, area, image.NewUniform(color.White), image.Point{}, draw.Src)
		}
		if at := bytes.IndexByte(img.Pix, 1); at >= 0 {
			t.Fatalf("%s: something is drawn at %d,%d", m.name, at%img.Stride, at/img.Stride)
		}
	}
}

// HIGH and LOW differ in shape: a black bar, or a black frame.
func TestRouteBanner(t *testing.T) {
	t.Parallel()
	for route, filled := range map[authorization.Route]bool{authorization.High: true, authorization.Low: false} {
		l := render(t, sign(t, string(route), ordinary(t, route)))
		img := opened(t, l)
		// The corner of the banner is its frame; a point well inside, left of
		// the letters, shows whether it is filled.
		if !dark(img, printableFrom, 8) || !dark(img, printableTo-1, 8+90-1) {
			t.Errorf("%s: no frame", route)
		}
		for _, p := range []image.Point{{printableFrom + 20, 8 + 45}, {printableTo - 20, 8 + 45}} {
			if dark(img, p.X, p.Y) != filled {
				t.Errorf("%s: at %v the banner is filled: %t", route, p, !filled)
			}
		}
		if first := l.lines[0]; first.text != string(route) || first.scale != 10 || (first.ink == white) != filled {
			t.Errorf("%s: %+v", route, first)
		}
	}
}

// The proposed label is about 62 by 76 mm; continuous stock lets the length
// follow the symbol. These are the lengths of the shipped layout.
func TestLabelLength(t *testing.T) {
	t.Parallel()
	for _, m := range samples(t) {
		l := render(t, m)
		height := opened(t, l).Bounds().Dy()
		if want := l.SymbolArea().Dy() + 262; height != want {
			t.Errorf("%s: %d dots long, want %d", m.name, height, want)
		}
		if millimetres := float64(height) * 25.4 / 300; millimetres > 81 {
			t.Errorf("%s: %.1f mm long", m.name, millimetres)
		}
	}
}

func TestSameRecordSameFile(t *testing.T) {
	t.Parallel()
	m := samples(t)[0]
	first, err := render(t, m).PNG()
	if err != nil {
		t.Fatal(err)
	}
	second, err := render(t, m).PNG()
	if err != nil || !bytes.Equal(first, second) {
		t.Errorf("the files differ, %v", err)
	}
}

// A label cannot be changed through what it hands out or was given.
func TestLabelIsNotShared(t *testing.T) {
	t.Parallel()
	m := samples(t)[0]
	envelope := bytes.Clone(m.envelope)
	l, err := Render(envelope, m.issuers)
	if err != nil {
		t.Fatal(err)
	}
	before, err := l.PNG()
	if err != nil {
		t.Fatal(err)
	}
	clear(envelope)
	picture := l.Image()
	clear(picture.Pix)
	picture.Palette[0] = color.Gray{}
	after, err := l.PNG()
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("the label changed, %v", err)
	}
}

// Nothing is drawn for a record that does not verify.
func TestRenderRefuses(t *testing.T) {
	t.Parallel()
	m := samples(t)[0]
	key := testKey(t, m.a.Issuer)
	changed := bytes.Clone(m.envelope)
	changed[bytes.Index(changed, []byte("Synthetic"))] ^= 1
	badSignature := bytes.Clone(m.envelope)
	badSignature[len(badSignature)-1] ^= 1
	for _, c := range []struct {
		name     string
		envelope []byte
		issuers  wire.KeySet
		code     wire.Code
	}{
		{"nothing", nil, m.issuers, wire.Malformed},
		{"cut off", m.envelope[:len(m.envelope)-1], m.issuers, wire.Malformed},
		{"a byte more", append(bytes.Clone(m.envelope), 0), m.issuers, wire.Malformed},
		{"over the limit", make([]byte, authorization.Limit+1), m.issuers, wire.TooLarge},
		{"a payload byte changed", changed, m.issuers, wire.BadSignature},
		{"a signature byte changed", badSignature, m.issuers, wire.BadSignature},
		{"nobody trusted", m.envelope, wire.KeySet{}, wire.UntrustedKey},
		{"another key trusted", m.envelope, trusting(t, m.a.Issuer, testKey(t, "other")), wire.UntrustedKey},
		{"the key of another appliance", m.envelope, trusting(t, "control-02", key), wire.IssuerMismatch},
		{"not a record", []byte("STP1AAAA"), m.issuers, ""},
	} {
		l, err := Render(c.envelope, c.issuers)
		code, refused := wire.CodeOf(err)
		if err == nil || !refused || (c.code != "" && code != c.code) {
			t.Errorf("%s: code %q, %v; want %q", c.name, code, err, c.code)
		}
		if l.Image() != nil || l.Record() != (authorization.Record{}) || !l.SymbolArea().Empty() || l.ModuleDots() != 0 {
			t.Errorf("%s: a label came with the refusal", c.name)
		}
		if _, err := l.PNG(); err == nil {
			t.Errorf("%s: the empty label made a file", c.name)
		}
	}
}

func TestResolutionNeedsAPNG(t *testing.T) {
	t.Parallel()
	for _, file := range [][]byte{nil, []byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)} {
		if out, err := withResolution(file); err == nil || out != nil {
			t.Errorf("%d bytes: %v", len(file), err)
		}
	}
}

// Every character a record can put on a label is in the font, each has its own
// shape, and a line the font or the tape cannot hold is refused, not cut.
func TestFont(t *testing.T) {
	t.Parallel()
	const printable = "abcdefghijklmnopqrstuvwxyz0123456789-: " +
		"HIGH LOW SYNTHETIC DATA ONLY BY ISSUED EXPIRES T Z"
	for _, r := range printable {
		if _, ok := glyph(r); !ok {
			t.Errorf("no character %q", r)
		}
	}
	shapes := map[string]rune{}
	for r := rune(0); r < 0x250; r++ {
		rows, ok := glyph(r)
		if !ok {
			continue
		}
		if len(rows) > glyphHeight {
			t.Errorf("%q: %d rows", r, len(rows))
		}
		full := make([]string, glyphHeight)
		for i := range full {
			full[i] = "....."
			if i < len(rows) {
				full[i] = rows[i]
			}
			if len(full[i]) != glyphWidth || strings.Trim(full[i], ".#") != "" {
				t.Errorf("%q: row %d is %q", r, i, full[i])
			}
		}
		shape := strings.Join(full, "")
		if blank := !strings.Contains(shape, "#"); blank != (r == ' ') {
			t.Errorf("%q: blank %t", r, blank)
		}
		if other, taken := shapes[shape]; taken {
			t.Errorf("%q and %q look the same", r, other)
		}
		shapes[shape] = r
	}
	// Capitals and digits stand on the line, so the banner's height holds them.
	for _, r := range "0123456789ABCDEGHILNOPRSTUWXYZ" {
		if rows, ok := glyph(r); !ok || len(rows) > capHeight {
			t.Errorf("%q: %d rows", r, len(rows))
		}
	}

	l := Label{picture: image.NewPaletted(image.Rect(0, 0, WidthDots, 100), color.Palette{color.White, color.Black})}
	for _, text := range []string{"", "?", "a_b", "é", strings.Repeat("a", 39)} {
		if err := l.centre(text, 0, textScale, black); err == nil {
			t.Errorf("%q was drawn", text)
		}
	}
	if err := l.centre(strings.Repeat("a", 38), 0, textScale, black); err != nil {
		t.Error(err)
	}
}

// What Render accepts, it draws so that the symbol reads back as the input.
func FuzzRender(f *testing.F) {
	m := sign(f, "seed", ordinary(f, authorization.High))
	f.Add(m.envelope)
	f.Add(m.envelope[:40])
	f.Add([]byte{0xd2, 0x84})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := Render(data, m.issuers)
		if err != nil {
			if l.Image() != nil {
				t.Fatal("a picture came with an error")
			}
			return
		}
		// Only what the trusted key signed can get here.
		if _, err := authorization.VerifyRecord(data, m.issuers); err != nil {
			t.Fatalf("drawn without verifying: %v", err)
		}
		text, _ := scan(t, l.Image(), l.SymbolArea())
		got, err := authorization.DecodeLabel(text)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("the symbol reads %q, %v", text, err)
		}
	})
}

// Every record that can be signed can be drawn, whatever its fields hold.
func FuzzRenderFields(f *testing.F) {
	f.Add("control-01", "Synthetic Person", "x", uint64(0), uint64(1), true)
	f.Add("c", strings.Repeat("é", 64), " ", uint64(wire.MaxTime-1), uint64(wire.MaxTime), false)
	f.Add("abcdefghijklmnopqrstuvwxyz012345", "who", "why", uint64(1_790_000_000), uint64(1_790_003_600), true)
	key := testKey(f, "fields")
	f.Fuzz(func(t *testing.T, issuer, who, why string, issued, expires uint64, high bool) {
		a := ordinary(t, authorization.Low)
		if high {
			a.Route = authorization.High
		}
		a.Issuer, a.Provenance.Who, a.Provenance.Why = issuer, who, why
		a.IssuedAt, a.ExpiresAt = issued, expires
		envelope, err := authorization.Sign(a, key)
		if err != nil {
			return // not a record
		}
		l, err := Render(envelope, trusting(t, issuer, key))
		if err != nil {
			t.Fatalf("a valid record has no label: %v", err)
		}
		// The route, the marking, the id, the issuer and the two times: no line
		// for any of the five Ws.
		if len(l.lines) != 6 {
			t.Fatalf("%d lines of text", len(l.lines))
		}
		text, _ := scan(t, l.Image(), l.SymbolArea())
		got, err := authorization.DecodeLabel(text)
		if err != nil || !bytes.Equal(got, envelope) {
			t.Fatalf("the symbol reads %q, %v", text, err)
		}
	})
}
