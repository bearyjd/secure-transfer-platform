package main

import (
	"bytes"
	"go/parser"
	"go/token"
	"testing"
)

func FuzzCapped(f *testing.F) {
	f.Add([]byte("one"), []byte("two"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var c capped
		for _, p := range [][]byte{a, b} {
			if n, err := c.Write(p); n != len(p) || err != nil {
				t.Fatalf("wrote %d of %d, %v", n, len(p), err)
			}
		}
		if want := append(bytes.Clone(a), b...); len(want) <= maxOutput && (c.over || !bytes.Equal(c.buf.Bytes(), want)) {
			t.Fatalf("holds %q", c.buf.Bytes())
		}
	})
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(asked))
	f.Add([]byte(`{"changed":{}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := parseRequest(data)
		if err == nil && (r.Base == "" || !commitID.MatchString(r.Fork) || !commitID.MatchString(r.Head) || r.Uncommitted < 0) {
			t.Fatalf("read %+v", r)
		}
	})
}

func FuzzReadRun(f *testing.F) {
	for _, s := range []string{eventPass, eventFail, eventLate, eventUnbuilt, "{", "text\n"} {
		f.Add([]byte(s), 0)
		f.Add([]byte(s), 1)
	}
	f.Fuzz(func(t *testing.T, stdout []byte, status int) {
		got := readRun(stdout, status)
		if got.outcome == survived && status != 0 {
			t.Fatalf("a pass with status %d", status)
		}
		if got.outcome.kills() && status == 0 {
			t.Fatal("a kill with a passing status")
		}
	})
}

func FuzzDecodeList(f *testing.F) {
	f.Add([]byte(`{"ImportPath":"a","DepOnly":true}{"ImportPath":"b"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		target, exports, err := decodeList(data)
		if _, named := exports[target.ImportPath]; err == nil && !named {
			t.Fatalf("%+v is not among %v", target, exports)
		}
	})
}

// Every edit of a file that parses stays within the file.
func FuzzMutants(f *testing.F) {
	for _, s := range []string{
		pairHead,
		"package p\n\nvar f = func(a, b int) bool { a += b; a++; return a < b && !(a == -b) }\n",
		"package p\n\nfunc f(c chan int) {\n\tswitch {\n\tcase true:\n\t\tdefer f(c)\n\t}\n\tselect {\n\tcase <-c: ;\n\t}\nL:\n}\n",
		"package p\r\n\r\n//line x.go:9\r\nfunc (T[A]) f() { x = `a\r\nb`; if x { break } else { go g() } }\r\n",
		"\ufeffpackage p\n\nfunc f() { for ; x; { continue } }",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
		if err != nil {
			return
		}
		codeText(src)
		for _, d := range declarationsOf(fset, parsed, src) {
			for _, m := range generate(fset, "p.go", src, d, nil) {
				if m.start < 0 || m.start > m.end || m.end > len(src) {
					t.Fatalf("an edit from %d to %d of %d bytes", m.start, m.end, len(src))
				}
				m.apply(src)
				m.describe()
			}
		}
	})
}
