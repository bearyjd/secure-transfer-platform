package printer

// The label's own bitmap font: only the characters a label can print, so that
// nothing is drawn with a font taken from the host. A character is five dots
// wide and nine high before scaling; the last two rows hold descenders. '#' is
// a dark dot.
const (
	glyphWidth  = 5
	glyphHeight = 9
	// capHeight is the height of a capital or a digit, without descenders.
	capHeight = 7
	// advance is the distance from one character to the next: the glyph and one
	// blank column.
	advance = glyphWidth + 1
)

// glyph returns the rows of a character, top first, and whether the font has
// it. Rows left out at the bottom are blank.
func glyph(r rune) ([]string, bool) {
	switch r {
	case ' ':
		return []string{}, true
	case '-':
		return []string{".....", ".....", ".....", "#####"}, true
	case ':':
		return []string{".....", "..#..", "..#..", ".....", "..#..", "..#.."}, true
	case '0':
		return []string{".###.", "#...#", "#..##", "#.#.#", "##..#", "#...#", ".###."}, true
	case '1':
		return []string{"..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."}, true
	case '2':
		return []string{".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"}, true
	case '3':
		return []string{"#####", "...#.", "..#..", "...#.", "....#", "#...#", ".###."}, true
	case '4':
		return []string{"...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."}, true
	case '5':
		return []string{"#####", "#....", "####.", "....#", "....#", "#...#", ".###."}, true
	case '6':
		return []string{"..##.", ".#...", "#....", "####.", "#...#", "#...#", ".###."}, true
	case '7':
		return []string{"#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."}, true
	case '8':
		return []string{".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."}, true
	case '9':
		return []string{".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."}, true
	case 'A':
		return []string{".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"}, true
	case 'B':
		return []string{"####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."}, true
	case 'C':
		return []string{".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."}, true
	case 'D':
		return []string{"###..", "#..#.", "#...#", "#...#", "#...#", "#..#.", "###.."}, true
	case 'E':
		return []string{"#####", "#....", "#....", "####.", "#....", "#....", "#####"}, true
	case 'G':
		return []string{".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".####"}, true
	case 'H':
		return []string{"#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"}, true
	case 'I':
		return []string{".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."}, true
	case 'L':
		return []string{"#....", "#....", "#....", "#....", "#....", "#....", "#####"}, true
	case 'N':
		return []string{"#...#", "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#"}, true
	case 'O':
		return []string{".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."}, true
	case 'P':
		return []string{"####.", "#...#", "#...#", "####.", "#....", "#....", "#...."}, true
	case 'R':
		return []string{"####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"}, true
	case 'S':
		return []string{".####", "#....", "#....", ".###.", "....#", "....#", "####."}, true
	case 'T':
		return []string{"#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."}, true
	case 'U':
		return []string{"#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."}, true
	case 'W':
		return []string{"#...#", "#...#", "#...#", "#.#.#", "#.#.#", "#.#.#", ".#.#."}, true
	case 'X':
		return []string{"#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"}, true
	case 'Y':
		return []string{"#...#", "#...#", "#...#", ".#.#.", "..#..", "..#..", "..#.."}, true
	case 'Z':
		return []string{"#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"}, true
	case 'a':
		return []string{".....", ".....", ".###.", "....#", ".####", "#...#", ".####"}, true
	case 'b':
		return []string{"#....", "#....", "#.##.", "##..#", "#...#", "#...#", "####."}, true
	case 'c':
		return []string{".....", ".....", ".###.", "#....", "#....", "#...#", ".###."}, true
	case 'd':
		return []string{"....#", "....#", ".##.#", "#..##", "#...#", "#...#", ".####"}, true
	case 'e':
		return []string{".....", ".....", ".###.", "#...#", "#####", "#....", ".###."}, true
	case 'f':
		return []string{"..##.", ".#..#", ".#...", "###..", ".#...", ".#...", ".#..."}, true
	case 'g':
		return []string{".....", ".....", ".####", "#...#", "#...#", "#..##", ".##.#", "....#", ".###."}, true
	case 'h':
		return []string{"#....", "#....", "#.##.", "##..#", "#...#", "#...#", "#...#"}, true
	case 'i':
		return []string{"..#..", ".....", ".##..", "..#..", "..#..", "..#..", ".###."}, true
	case 'j':
		return []string{"...#.", ".....", "..##.", "...#.", "...#.", "...#.", "...#.", "#..#.", ".##.."}, true
	case 'k':
		return []string{"#....", "#....", "#..#.", "#.#..", "##...", "#.#..", "#..#."}, true
	case 'l':
		return []string{".##..", "..#..", "..#..", "..#..", "..#..", "..#..", "...##"}, true
	case 'm':
		return []string{".....", ".....", "##.#.", "#.#.#", "#.#.#", "#.#.#", "#.#.#"}, true
	case 'n':
		return []string{".....", ".....", "#.##.", "##..#", "#...#", "#...#", "#...#"}, true
	case 'o':
		return []string{".....", ".....", ".###.", "#...#", "#...#", "#...#", ".###."}, true
	case 'p':
		return []string{".....", ".....", "####.", "#...#", "#...#", "##..#", "#.##.", "#....", "#...."}, true
	case 'q':
		return []string{".....", ".....", ".####", "#...#", "#...#", "#..##", ".##.#", "....#", "....#"}, true
	case 'r':
		return []string{".....", ".....", "#.##.", "##..#", "#....", "#....", "#...."}, true
	case 's':
		return []string{".....", ".....", ".####", "#....", ".###.", "....#", "####."}, true
	case 't':
		return []string{".#...", ".#...", "###..", ".#...", ".#...", ".#..#", "..##."}, true
	case 'u':
		return []string{".....", ".....", "#...#", "#...#", "#...#", "#..##", ".##.#"}, true
	case 'v':
		return []string{".....", ".....", "#...#", "#...#", "#...#", ".#.#.", "..#.."}, true
	case 'w':
		return []string{".....", ".....", "#...#", "#...#", "#.#.#", "#.#.#", ".#.#."}, true
	case 'x':
		return []string{".....", ".....", "#...#", ".#.#.", "..#..", ".#.#.", "#...#"}, true
	case 'y':
		return []string{".....", ".....", "#...#", "#...#", "#...#", "#..##", ".##.#", "....#", ".###."}, true
	case 'z':
		return []string{".....", ".....", "#####", "...#.", "..#..", ".#...", "#####"}, true
	}
	return nil, false
}
