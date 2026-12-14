// Package printer draws the label of a transfer authorization as an image for
// 62 mm continuous label stock: the route, the QR symbol that carries the
// signed authorization (internal/authorization/qr) and the few facts a person
// reads. It draws a picture only. It drives no printer: the model is not
// confirmed (D-21), so nothing here shows that a label prints, or scans.
//
// The size and layout are provisional (docs/requests/T-060.md). The final
// label layout is not designed.
//
// A label is made only from a signed authorization that verifies under a key
// the caller trusts, and every fact on it is read from that record, so the
// printed route cannot differ from the signed one. It does not look at the
// time.
//
// The QR symbol shows everything the authorization says, the five Ws included,
// to anyone who scans it. Contract version 1 defines that for synthetic data
// only (D-13, open). The five Ws are not printed as text.
package printer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"slices"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/qr"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	// TapeMillimetres is the width of the label stock.
	TapeMillimetres = 62
	// DotsPerInch is the assumed resolution of the printer.
	DotsPerInch = qr.PrinterDotsPerInch
	// WidthDots is the width of a label image: TapeMillimetres at DotsPerInch,
	// rounded down to a whole dot (an inch is 25.4 mm).
	WidthDots = TapeMillimetres * DotsPerInch * 10 / 254
	// PrintableDots is the assumed width the printer can mark, centred on the
	// tape. Everything dark on a label lies inside it.
	PrintableDots = qr.PrintableDots
	// Margin is the blank on each side of the printable width.
	Margin = (WidthDots - PrintableDots) / 2

	// dotsPerMetre is DotsPerInch as a PNG file states it, rounded to the
	// nearest whole number.
	dotsPerMetre = (DotsPerInch*10000 + 127) / 254
)

// The layout, in printer dots.
const (
	edge         = 8  // blank above the first and below the last element
	bannerScale  = 10 // size of the route's characters
	bannerPad    = 10 // blank above and below them inside the banner
	bannerBorder = 6  // frame of a LOW banner
	bannerGap    = 6  // blank under the banner
	textScale    = 3  // size of the other characters
	linePitch    = glyphHeight*textScale + 3
)

// synthetic is printed on every label: contract version 1 covers synthetic data
// only.
const synthetic = "SYNTHETIC DATA ONLY"

// The palette of a label image.
const (
	white uint8 = iota
	black
)

// textLine is one line of text as it was drawn, from the top left of its first
// character.
type textLine struct {
	text  string
	x, y  int
	scale int
	ink   uint8
}

// Label is the picture of one authorization's label. The zero value is empty. A
// Label is not changed after it is made.
type Label struct {
	record     authorization.Record
	picture    *image.Paletted
	symbol     image.Rectangle
	moduleDots int
	lines      []textLine
}

// Render verifies a signed authorization (steps 1 to 14 of PROTOCOL.md's
// verification order, with issuers as the trusted authorization-signing keys)
// and draws its label. A refusal of the record carries the code of the step
// that fails. Nothing is drawn for a record that is refused.
//
// The window of the authorization is not checked, and nothing is said about
// whether it may be acted on: SOURCE decides that.
func Render(envelope []byte, issuers wire.KeySet) (Label, error) {
	// The caller keeps its slice: what is verified is what is drawn.
	envelope = bytes.Clone(envelope)
	record, err := authorization.VerifyRecord(envelope, issuers)
	if err != nil {
		return Label{}, fmt.Errorf("label: %w", err)
	}
	symbol, err := qr.Encode(envelope)
	if err != nil {
		return Label{}, fmt.Errorf("label: %w", err)
	}
	module, err := symbol.ModuleDots(PrintableDots)
	if err != nil {
		return Label{}, fmt.Errorf("label: %w", err)
	}
	side := (symbol.Size() + 2*qr.QuietZone) * module

	banner := image.Rect(Margin, edge, Margin+PrintableDots, edge+capHeight*bannerScale+2*bannerPad)
	marking := banner.Max.Y + bannerGap
	left := Margin + (PrintableDots-side)/2
	square := image.Rect(left, marking+linePitch, left+side, marking+linePitch+side)
	below := []string{
		record.TransferID.String(),
		"BY " + record.Issuer,
		"ISSUED " + stamp(record.IssuedAt),
		"EXPIRES " + stamp(record.ExpiresAt),
	}
	height := square.Max.Y + len(below)*linePitch + edge

	l := Label{
		record:     record,
		picture:    image.NewPaletted(image.Rect(0, 0, WidthDots, height), color.Palette{white: color.Gray{Y: 0xff}, black: color.Gray{}}),
		symbol:     square,
		moduleDots: module,
	}

	// The two routes differ in shape, not only in their letters: HIGH is white
	// on a black bar, LOW black in a black frame.
	ink := black
	switch record.Route {
	case authorization.High:
		l.fill(banner, black)
		ink = white
	case authorization.Low:
		l.fill(banner, black)
		l.fill(banner.Inset(bannerBorder), white)
	default:
		return Label{}, errors.New("label: the record has no route this label can show")
	}
	if err := l.centre(string(record.Route), banner.Min.Y+bannerPad, bannerScale, ink); err != nil {
		return Label{}, fmt.Errorf("label: %w", err)
	}
	if err := l.centre(synthetic, marking, textScale, black); err != nil {
		return Label{}, fmt.Errorf("label: %w", err)
	}
	for y := range symbol.Size() {
		for x := range symbol.Size() {
			if symbol.Dark(x, y) {
				corner := square.Min.Add(image.Pt((x+qr.QuietZone)*module, (y+qr.QuietZone)*module))
				l.fill(image.Rectangle{Min: corner, Max: corner.Add(image.Pt(module, module))}, black)
			}
		}
	}
	for i, text := range below {
		if err := l.centre(text, square.Max.Y+i*linePitch, textScale, black); err != nil {
			return Label{}, fmt.Errorf("label: %w", err)
		}
	}
	return l, nil
}

// stamp writes a time of a verified record, which is at most the end of the
// year 9999, in UTC.
func stamp(seconds uint64) string {
	return time.Unix(int64(seconds), 0).UTC().Format("2006-01-02T15:04:05Z") //nolint:gosec // At most the contract's largest time.
}

// fill gives every dot of the area, as far as it lies on the picture, the ink.
func (l *Label) fill(area image.Rectangle, ink uint8) {
	area = area.Intersect(l.picture.Rect)
	if area.Empty() {
		return
	}
	row := bytes.Repeat([]byte{ink}, area.Dx())
	for y := area.Min.Y; y < area.Max.Y; y++ {
		copy(l.picture.Pix[l.picture.PixOffset(area.Min.X, y):], row)
	}
}

// centre draws a line of text in the middle of the tape with its top at y. A
// line that is wider than the printable width, or holds a character the font
// does not have, is an error: nothing is cut off or replaced.
func (l *Label) centre(text string, y, scale int, ink uint8) error {
	// Every character the font has is one byte. A longer one has no glyph and
	// is refused below.
	width := (len(text)*advance - (advance - glyphWidth)) * scale
	if text == "" || width > PrintableDots {
		return fmt.Errorf("a line of %d characters does not fit the label", len(text))
	}
	line := textLine{text: text, x: (WidthDots - width) / 2, y: y, scale: scale, ink: ink}
	x := line.x
	for _, r := range text {
		rows, ok := glyph(r)
		if !ok {
			return fmt.Errorf("the font has no character %U", r)
		}
		for row, dots := range rows {
			for column, dot := range dots {
				if dot == '#' {
					corner := image.Pt(x+column*scale, y+row*scale)
					l.fill(image.Rectangle{Min: corner, Max: corner.Add(image.Pt(scale, scale))}, ink)
				}
			}
		}
		x += advance * scale
	}
	l.lines = append(l.lines, line)
	return nil
}

// Record returns the verified authorization the label was made from.
func (l Label) Record() authorization.Record { return l.record }

// Image returns a copy of the picture, one pixel a printer dot, or nil for the
// zero Label.
func (l Label) Image() *image.Paletted {
	if l.picture == nil {
		return nil
	}
	return &image.Paletted{
		Pix:     slices.Clone(l.picture.Pix),
		Stride:  l.picture.Stride,
		Rect:    l.picture.Rect,
		Palette: slices.Clone(l.picture.Palette),
	}
}

// SymbolArea is the square of the picture that holds the QR symbol and its
// quiet zone, and nothing else.
func (l Label) SymbolArea() image.Rectangle { return l.symbol }

// ModuleDots is the side of one module of the symbol, in printer dots.
func (l Label) ModuleDots() int { return l.moduleDots }

// PNG returns the picture as a PNG file that states its resolution, so that at
// its own size it is TapeMillimetres wide (to within a dot).
func (l Label) PNG() ([]byte, error) {
	if l.picture == nil {
		return nil, errors.New("label: empty label")
	}
	var file bytes.Buffer
	if err := png.Encode(&file, l.picture); err != nil {
		return nil, fmt.Errorf("label: encode PNG: %w", err)
	}
	return withResolution(file.Bytes())
}

// withResolution puts a pHYs chunk after the header chunk of a PNG file, which
// image/png does not write.
func withResolution(file []byte) ([]byte, error) {
	// The signature (8 bytes), then IHDR: length, type, 13 bytes and checksum.
	const header = 8 + 4 + 4 + 13 + 4
	if len(file) < header || string(file[12:16]) != "IHDR" {
		return nil, errors.New("label: the PNG file does not begin with its header")
	}
	data := []byte("pHYs")
	data = binary.BigEndian.AppendUint32(data, dotsPerMetre) // across
	data = binary.BigEndian.AppendUint32(data, dotsPerMetre) // down
	data = append(data, 1)                                   // the unit is the metre
	// The length counts what follows the type.
	chunk := binary.BigEndian.AppendUint32(nil, 9)
	chunk = append(chunk, data...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(data))
	return slices.Concat(file[:header], chunk, file[header:]), nil
}
