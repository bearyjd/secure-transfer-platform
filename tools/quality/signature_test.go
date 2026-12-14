package main

import (
	"context"
	"go/types"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// signatures declares one function, method or variable for each rule of what
// takes input from outside. Those named In... take it, and the comment of each
// says which parameters; those named Out... do not.
const signatures = `package s

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
)

type Raw []byte
type Label string
type Number int
type Digest [32]byte
type List []Raw
type Loop []Loop
type Tree map[string]Tree
type Failure struct{}

func (Failure) Error() string { return "" }

type Flag uint8
type Store struct{}

func (Store) Read(id int) error { return nil }

type Stream struct{}

func (*Stream) Read(p []byte) (int, error) { return 0, nil }

type Other struct{ fs fs.FS }
type Opener interface{ Open(name string) (fs.File, error) }

func InBytes(data []byte)                          {}
func InByte(data [4]byte) int                      { return 0 }
func InNamedBytes(raw Raw) string                  { return "" }
func InList(all List) string                       { return "" }
func InPointer(p *[]byte) string                   { return "" }
func InVariadic(all ...[]byte) string              { return "" }
func InMapValue(m map[int][]byte) string           { return "" }
func InMapKey(m map[Digest]int) string             { return "" }
func InChan(c chan []byte) string                  { return "" }
func InReader(r io.Reader) string                  { return "" }
func InReadCloser(r io.ReadCloser) string          { return "" }
func InReaderAt(r io.ReaderAt) string              { return "" }
func InByteReader(r io.ByteReader) string          { return "" }
func InRuneReader(r io.RuneReader) string          { return "" }
func InFile(f *os.File) string                     { return "" }
func InBuffer(b bytes.Buffer) string               { return "" }
func InBufio(r *bufio.Reader) string               { return "" }
func InScanner(s *bufio.Scanner) string            { return "" }
func InRequest(r *http.Request) string             { return "" }
func InDecoder(d *json.Decoder) string             { return "" }
func InFS(f fs.FS) string                          { return "" }
func InOpener(o Opener) string                     { return "" }
func InStream(s Stream) string                     { return "" }
func InFlags(f []Flag) string                      { return "" }
func InGenericBytes[T ~[]byte](v T) string         { return "" }
func InGenericText[T string | int](v T) error      { return nil }
func InGenericPlain[T interface{ string }](v T) int { return 0 }
func InGenericReader[T io.Reader](v T) string      { return "" }

type text interface{ ~string }

func InGenericNested[T text](v T) bool { return false }

func InGenericElement[B ~byte](v []B) string             { return "" }
func InGenericList[T ~[]E, E ~byte](v T) string          { return "" }
func InGenericRunes[R ~rune](v []R) error                { return nil }
func OutGenericElement[N ~int | ~float64](v []N) error   { return nil }
func OutGenericAnyElement[E any](v []E) error            { return nil }

func InError(s string) error                  { return nil }
func InOwnError(s string) (string, Failure)   { return "", Failure{} }
func InBool(s string) bool                    { return false }
func InNumber(s string) int                   { return 0 }
func InNothing(s string)                      {}
func InStruct(s string) Other                 { return Other{} }
func InTexts(s []string) (string, int)        { return "", 0 }
func InRunes(r []rune) bool                   { return false }
func InLabel(l Label) error                   { return nil }
func InUnnamed(string) error                  { return nil }
func ParseName(s string) string               { return s }
func DecodeName(s string) string              { return s }
func UnmarshalName(s string) string           { return s }
func VerifyName(s string) string              { return s }
func ValidateName(s string) string            { return s }
func InMixed(n int, s string, b []byte) error { return nil }

func (r Raw) InReceiverCheck() error     { return nil }
func (r *Raw) InReceiverPointer() bool   { return false }
func (l Label) InReceiverValid() bool    { return false }
func (d Digest) InReceiverArray() error  { return nil }
func (l Label) ParseSelf() Number        { return 0 }
func (Label) InMethod(b []byte)          {}

var InVar = func(b []byte) error { return nil }

// Nothing can be handed to it, so it is not even listed.
func NoInput() error { return nil }

func OutNumber(n int) error                      { return nil }
func OutFormat(job int, title string) string     { return "" }
func OutTexts(s string) []string                 { return nil }
func OutToBytes(s string) []byte                 { return nil }
func OutPairs(s string) (string, [][]byte)       { return "", nil }
func OutStruct(o Other) error                    { return nil }
func OutAny(v any) error                         { return nil }
func OutWriter(w io.Writer) error                { return nil }
func OutStore(s Store) error                     { return nil }
func OutFunc(f func() []byte) error              { return nil }
func OutGeneric[T any](v T) error                { return nil }
func OutComparable[T comparable](v T) bool       { return false }
func OutGenericNumber[T ~int | ~float64](v T) error { return nil }
func OutLoop(l Loop) error                       { return nil }
func (l Label) OutString() string                { return "" }
func (r Raw) OutLen() int                        { return 0 }
func (r Raw) OutBytes() []byte                   { return nil }
func (n Number) OutReceiverNumber() error        { return nil }
func (o Other) OutReceiverStruct() error         { return nil }
func (l Loop) OutReceiverLoop() error            { return nil }
func (l Label) OutMethod(n int) string           { return "" }
`

func TestWhatTakesInputFromOutside(t *testing.T) {
	head := module(t, map[string]string{"s/s.go": signatures})
	pkgs, err := goList(context.Background(), head.root, goCommand)
	if err != nil {
		t.Fatal(err)
	}
	c, err := typeCheck(pkgs, "example.test/m/s", "example.test/m/s", head.root+"/s", []string{"s.go"})
	if err != nil {
		t.Fatal(err)
	}
	decls, err := declarations("s/s.go", head.files["s/s.go"].src)
	if err != nil {
		t.Fatal(err)
	}
	var judged []string
	for _, d := range decls {
		obj := c.object(d)
		if obj == nil {
			t.Fatalf("no object for %s", d.full())
		}
		sig, ok := obj.Type().Underlying().(*types.Signature)
		if !ok {
			continue
		}
		in := strings.HasPrefix(d.name, "In") || namedAsParser(d.name)
		if !in && !strings.HasPrefix(d.name, "Out") {
			// The Read and Error methods of the types above.
			continue
		}
		judged = append(judged, d.name)
		if got := takesInput(d.name, sig, c.pkg); (len(got) > 0) != in {
			t.Errorf("%s: takes input %q, want %v", d.full(), got, in)
		}
	}
	// Every function of the table was listed and judged.
	var table []string
	named := regexp.MustCompile(`(?m)^(?:func (?:\([^)]*\) )?|var )((?:In|Out|Parse|Decode|Unmarshal|Verify|Validate)\w*)`)
	for _, m := range named.FindAllStringSubmatch(signatures, -1) {
		table = append(table, m[1])
	}
	slices.Sort(table)
	slices.Sort(judged)
	if !slices.Equal(judged, table) {
		t.Errorf("judged %q, the table holds %q", judged, table)
	}
	for name, want := range map[string][]string{
		"InMixed":           {"s string", "b []byte"},
		"InUnnamed":         {"_ string"},
		"InLabel":           {"l Label"},
		"InReader":          {"r io.Reader"},
		"InReceiverCheck":   {"receiver Raw"},
		"InReceiverPointer": {"receiver *Raw"},
		"InMethod":          {"b []byte"},
	} {
		i := slices.IndexFunc(decls, func(d exported) bool { return d.name == name })
		sig := c.object(decls[i]).Type().Underlying().(*types.Signature)
		if got := takesInput(name, sig, c.pkg); !slices.Equal(got, want) {
			t.Errorf("%s: takes input %q, want %q", name, got, want)
		}
	}
}
