package printer

import (
	"image"
	"image/color"
	"image/draw"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/qr"
)

// fontSheet states what every character of a label looks like: nine rows of five
// dots, '#' dark, several characters side by side so that a person can read the
// shapes. It is stated here apart from font.go. The tests of the picture compare
// the dots of a label with this sheet and never ask the package what a character
// looks like, so a character that is drawn as another one shows.
var fontSheet = []struct {
	characters string
	rows       [9]string
}{
	{"012345", [9]string{
		".###.  ..#..  .###.  #####  ...#.  #####",
		"#...#  .##..  #...#  ...#.  ..##.  #....",
		"#..##  ..#..  ....#  ..#..  .#.#.  ####.",
		"#.#.#  ..#..  ...#.  ...#.  #..#.  ....#",
		"##..#  ..#..  ..#..  ....#  #####  ....#",
		"#...#  ..#..  .#...  #...#  ...#.  #...#",
		".###.  .###.  #####  .###.  ...#.  .###.",
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
	}},
	{"6789", [9]string{
		"..##.  #####  .###.  .###.",
		".#...  ....#  #...#  #...#",
		"#....  ...#.  #...#  #...#",
		"####.  ..#..  .###.  .####",
		"#...#  .#...  #...#  ....#",
		"#...#  .#...  #...#  ...#.",
		".###.  .#...  .###.  .##..",
		".....  .....  .....  .....",
		".....  .....  .....  .....",
	}},
	{"ABCDEG", [9]string{
		".###.  ####.  .###.  ###..  #####  .###.",
		"#...#  #...#  #...#  #..#.  #....  #...#",
		"#...#  #...#  #....  #...#  #....  #....",
		"#####  ####.  #....  #...#  ####.  #.###",
		"#...#  #...#  #....  #...#  #....  #...#",
		"#...#  #...#  #...#  #..#.  #....  #...#",
		"#...#  ####.  .###.  ###..  #####  .####",
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
	}},
	{"HILNOP", [9]string{
		"#...#  .###.  #....  #...#  .###.  ####.",
		"#...#  ..#..  #....  #...#  #...#  #...#",
		"#...#  ..#..  #....  ##..#  #...#  #...#",
		"#####  ..#..  #....  #.#.#  #...#  ####.",
		"#...#  ..#..  #....  #..##  #...#  #....",
		"#...#  ..#..  #....  #...#  #...#  #....",
		"#...#  .###.  #####  #...#  .###.  #....",
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
	}},
	{"RSTUWX", [9]string{
		"####.  .####  #####  #...#  #...#  #...#",
		"#...#  #....  ..#..  #...#  #...#  #...#",
		"#...#  #....  ..#..  #...#  #...#  .#.#.",
		"####.  .###.  ..#..  #...#  #.#.#  ..#..",
		"#.#..  ....#  ..#..  #...#  #.#.#  .#.#.",
		"#..#.  ....#  ..#..  #...#  #.#.#  #...#",
		"#...#  ####.  ..#..  .###.  .#.#.  #...#",
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
	}},
	{"YZ-: ", [9]string{
		"#...#  #####  .....  .....  .....",
		"#...#  ....#  .....  ..#..  .....",
		"#...#  ...#.  .....  ..#..  .....",
		".#.#.  ..#..  #####  .....  .....",
		"..#..  .#...  .....  ..#..  .....",
		"..#..  #....  .....  ..#..  .....",
		"..#..  #####  .....  .....  .....",
		".....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....",
	}},
	{"abcdef", [9]string{
		".....  #....  .....  ....#  .....  ..##.",
		".....  #....  .....  ....#  .....  .#..#",
		".###.  #.##.  .###.  .##.#  .###.  .#...",
		"....#  ##..#  #....  #..##  #...#  ###..",
		".####  #...#  #....  #...#  #####  .#...",
		"#...#  #...#  #...#  #...#  #....  .#...",
		".####  ####.  .###.  .####  .###.  .#...",
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
	}},
	{"ghijkl", [9]string{
		".....  #....  ..#..  ...#.  #....  .##..",
		".....  #....  .....  .....  #....  ..#..",
		".####  #.##.  .##..  ..##.  #..#.  ..#..",
		"#...#  ##..#  ..#..  ...#.  #.#..  ..#..",
		"#...#  #...#  ..#..  ...#.  ##...  ..#..",
		"#..##  #...#  ..#..  ...#.  #.#..  ..#..",
		".##.#  #...#  .###.  ...#.  #..#.  ...##",
		"....#  .....  .....  #..#.  .....  .....",
		".###.  .....  .....  .##..  .....  .....",
	}},
	{"mnopqr", [9]string{
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
		"##.#.  #.##.  .###.  ####.  .####  #.##.",
		"#.#.#  ##..#  #...#  #...#  #...#  ##..#",
		"#.#.#  #...#  #...#  #...#  #...#  #....",
		"#.#.#  #...#  #...#  ##..#  #..##  #....",
		"#.#.#  #...#  .###.  #.##.  .##.#  #....",
		".....  .....  .....  #....  ....#  .....",
		".....  .....  .....  #....  ....#  .....",
	}},
	{"stuvwx", [9]string{
		".....  .#...  .....  .....  .....  .....",
		".....  .#...  .....  .....  .....  .....",
		".####  ###..  #...#  #...#  #...#  #...#",
		"#....  .#...  #...#  #...#  #...#  .#.#.",
		".###.  .#...  #...#  #...#  #.#.#  ..#..",
		"....#  .#..#  #..##  .#.#.  #.#.#  .#.#.",
		"####.  ..##.  .##.#  ..#..  .#.#.  #...#",
		".....  .....  .....  .....  .....  .....",
		".....  .....  .....  .....  .....  .....",
	}},
	{"yz", [9]string{
		".....  .....",
		".....  .....",
		"#...#  #####",
		"#...#  ...#.",
		"#...#  ..#..",
		"#..##  .#...",
		".##.#  #####",
		"....#  .....",
		".###.  .....",
	}},
}

// sheet is the font sheet by character.
func sheet(t testing.TB) map[rune][9]string {
	t.Helper()
	font := map[rune][9]string{}
	for _, block := range fontSheet {
		characters := []rune(block.characters)
		var shapes [9][]string
		for y, row := range block.rows {
			shapes[y] = strings.Fields(row)
			if len(shapes[y]) != len(characters) {
				t.Fatalf("sheet %q: row %d holds %d characters", block.characters, y, len(shapes[y]))
			}
		}
		for i, r := range characters {
			if _, twice := font[r]; twice {
				t.Fatalf("sheet: %q is stated twice", r)
			}
			var rows [9]string
			for y := range rows {
				rows[y] = shapes[y][i]
				if len(rows[y]) != 5 || strings.Trim(rows[y], ".#") != "" {
					t.Fatalf("sheet: row %d of %q is %q", y, r, rows[y])
				}
			}
			font[r] = rows
		}
	}
	return font
}

// The layout of a label as the tests state it, in printer dots.
const (
	topEdge      = 8
	bannerBottom = topEdge + 7*10 + 2*10 // the route's capitals and their padding
	lowFrame     = 6
	markingTop   = bannerBottom + 6
	textSize     = 3
	textPitch    = 9*textSize + 3
	symbolTop    = markingTop + textPitch
)

// Outside the QR symbol a label is, dot for dot, the banner of its route and its
// five lines of text where the layout of docs/requests/T-060.md puts them, drawn
// with the characters of the sheet. Nothing here is taken from the package's
// font, layout or account of what it drew. Between them the samples draw every
// character of the sheet.
func TestLabelPicture(t *testing.T) {
	t.Parallel()
	font := sheet(t)
	drawn := map[rune]bool{}
	utc := func(seconds uint64) string {
		return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339) //nolint:gosec // At most the contract's largest time.
	}
	for _, m := range samples(t) {
		l := render(t, m)
		img := opened(t, l)

		symbol, err := qr.Encode(m.envelope)
		if err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		modules := symbol.Size() + 2*quietModules
		side := (printableTo - printableFrom) / modules * modules
		left := printableFrom + (printableTo-printableFrom-side)/2
		square := image.Rect(left, symbolTop, left+side, symbolTop+side)
		if l.SymbolArea() != square {
			t.Fatalf("%s: the symbol is at %v, want %v", m.name, l.SymbolArea(), square)
		}

		want := image.NewPaletted(image.Rect(0, 0, imageWidth, square.Max.Y+4*textPitch+topEdge),
			color.Palette{color.White, color.Black})
		paint := func(area image.Rectangle, c color.Color) {
			draw.Draw(want, area, image.NewUniform(c), image.Point{}, draw.Src)
		}
		write := func(text string, top, size int, c color.Color) {
			// A character is five dots and one blank column; the last has none.
			x := (imageWidth - (utf8.RuneCountInString(text)*6-1)*size) / 2
			for _, r := range text {
				rows, ok := font[r]
				if !ok {
					t.Fatalf("%s: the sheet does not show %q", m.name, r)
				}
				drawn[r] = true
				for row := range rows {
					for column := range rows[row] {
						if rows[row][column] == '#' {
							corner := image.Pt(x+column*size, top+row*size)
							paint(image.Rectangle{Min: corner, Max: corner.Add(image.Pt(size, size))}, c)
						}
					}
				}
				x += 6 * size
			}
		}

		banner := image.Rect(printableFrom, topEdge, printableTo, bannerBottom)
		paint(banner, color.Black)
		var routeInk color.Color = color.White
		if m.a.Route == authorization.Low {
			paint(banner.Inset(lowFrame), color.White)
			routeInk = color.Black
		}
		write(string(m.a.Route), topEdge+10, 10, routeInk)
		write("SYNTHETIC DATA ONLY", markingTop, textSize, color.Black)
		for i, text := range []string{
			m.a.TransferID.String(),
			"BY " + m.a.Issuer,
			"ISSUED " + utc(m.a.IssuedAt),
			"EXPIRES " + utc(m.a.ExpiresAt),
		} {
			write(text, square.Max.Y+i*textPitch, textSize, color.Black)
		}

		if img.Bounds() != want.Bounds() {
			t.Fatalf("%s: the picture is %v, want %v", m.name, img.Bounds(), want.Bounds())
		}
		// The symbol is compared module by module in TestLabelSymbolGeometry.
		draw.Draw(want, square, img, square.Min, draw.Src)
	dots:
		for y := range want.Rect.Dy() {
			for x := range imageWidth {
				if got := img.ColorIndexAt(x, y); got != want.ColorIndexAt(x, y) {
					t.Errorf("%s: the dot at %d,%d is colour %d, want %d", m.name, x, y, got, want.ColorIndexAt(x, y))
					break dots
				}
			}
		}
	}
	for r := range font {
		if r != ' ' && !drawn[r] {
			t.Errorf("no sample draws %q", r)
		}
	}
}

// The font draws no character that the sheet does not show, so none can be added
// without stating its shape.
func TestFontHasOnlyTheSheetsCharacters(t *testing.T) {
	t.Parallel()
	font := sheet(t)
	for r := rune(0); r <= utf8.MaxRune; r++ {
		_, has := glyph(r)
		if _, shown := font[r]; has != shown {
			t.Errorf("%q: in the font %t, on the sheet %t", r, has, shown)
		}
	}
}
