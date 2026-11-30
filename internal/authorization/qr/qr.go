// Package qr makes the QR symbol of a transfer authorization label: the label
// text of internal/authorization in an ISO/IEC 18004 symbol, by the encoder of
// github.com/makiuchi-d/gozxing, with the fixed parameters below.
//
// The parameters are provisional (docs/requests/T-020.md). They are worked out
// for 62 mm continuous labels from an assumed printable width and resolution:
// the printer model is not confirmed (D-21), and no printed label has been read
// with the scanner. docs/PROTOCOL.md section 1 leaves to T-020 to prove whether
// 1024 bytes scan reliably: nothing here proves it, and it remains open.
//
// The symbol shows everything the authorization says to anyone who scans it
// (D-13, open): synthetic data only.
package qr

import (
	"fmt"

	"github.com/makiuchi-d/gozxing/qrcode/decoder"
	"github.com/makiuchi-d/gozxing/qrcode/encoder"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
)

const (
	// QuietZone is the blank margin a symbol needs on every side, in modules
	// (ISO/IEC 18004). It is not part of a Symbol: whoever prints one adds it.
	QuietZone = 4
	// MaxVersion is the largest QR version a label may have. It holds a signed
	// authorization of authorization.Limit bytes at error correction level M.
	MaxVersion = 28
	// PrinterDotsPerInch and PrintableDots are the assumed resolution and
	// printable width, in dots, of the printer on a 62 mm label.
	PrinterDotsPerInch = 300
	PrintableDots      = 696
	// MinModuleDots is the smallest module a label may be printed with, in
	// printer dots: 5 dots are about 0.42 mm.
	MinModuleDots = 5
)

// Symbol is a QR symbol without its quiet zone. The zero value is empty.
type Symbol struct {
	version, size int
	dark          []bool
}

// Encode returns the symbol that carries a signed authorization of at most
// authorization.Limit bytes, with error correction level M. It refuses a symbol
// that would be larger than MaxVersion: it never lowers the error correction to
// make one fit.
func Encode(envelope []byte) (Symbol, error) {
	text, err := authorization.EncodeLabel(envelope)
	if err != nil {
		return Symbol{}, fmt.Errorf("qr: %w", err)
	}
	code, err := encoder.Encoder_encodeWithoutHint(text, decoder.ErrorCorrectionLevel_M)
	if err != nil {
		return Symbol{}, fmt.Errorf("qr: encode: %w", err)
	}
	version := code.GetVersion().GetVersionNumber()
	if version > MaxVersion {
		return Symbol{}, fmt.Errorf("qr: version %d is above %d", version, MaxVersion)
	}
	matrix := code.GetMatrix()
	size := matrix.GetWidth()
	if size != matrix.GetHeight() || size != 17+4*version {
		return Symbol{}, fmt.Errorf("qr: the encoder made a matrix of %d by %d for version %d",
			size, matrix.GetHeight(), version)
	}
	s := Symbol{version: version, size: size, dark: make([]bool, size*size)}
	for y := range size {
		for x := range size {
			switch module := matrix.Get(x, y); module {
			case 0:
			case 1:
				s.dark[y*size+x] = true
			default:
				return Symbol{}, fmt.Errorf("qr: the encoder left a module unset")
			}
		}
	}
	return s, nil
}

// Version is the QR version, 1 to MaxVersion.
func (s Symbol) Version() int { return s.version }

// Size is the number of modules along a side, without the quiet zone.
func (s Symbol) Size() int { return s.size }

// Dark reports whether the module in column x and row y is dark. Outside the
// symbol, as in the quiet zone, nothing is.
func (s Symbol) Dark(x, y int) bool {
	return x >= 0 && y >= 0 && x < s.size && y < s.size && s.dark[y*s.size+x]
}

// ModuleDots returns the size, in printer dots, of the largest module with which
// the symbol and its quiet zone fit in a width of dots. It is an error if that
// is under MinModuleDots, or the symbol is empty.
func (s Symbol) ModuleDots(dots int) (int, error) {
	if s.size == 0 {
		return 0, fmt.Errorf("qr: empty symbol")
	}
	module := dots / (s.size + 2*QuietZone)
	if module < MinModuleDots {
		return 0, fmt.Errorf("qr: %d modules do not fit %d dots at %d dots a module",
			s.size+2*QuietZone, dots, MinModuleDots)
	}
	return module, nil
}
