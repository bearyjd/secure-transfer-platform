package provenance_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

type vector struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	Error string `json:"error"`
}

func vectors(t testing.TB) (valid, invalid []vector) {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/vectors/provenance.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct{ Valid, Invalid []vector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(file.Valid) < 3 || len(file.Invalid) < 3 {
		t.Fatalf("%d valid and %d invalid vectors", len(file.Valid), len(file.Invalid))
	}
	return file.Valid, file.Invalid
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func good() provenance.Provenance {
	return provenance.Provenance{
		Who: "Synthetic originator", What: "Synthetic test package", When: 1_700_000_000,
		Where: "Test environment", Why: "Unit testing",
	}
}

func TestVectors(t *testing.T) {
	t.Parallel()
	valid, invalid := vectors(t)
	for _, v := range valid {
		data := unhex(t, v.Hex)
		p, err := provenance.Parse(data)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		// The record encodes to exactly the vector's bytes.
		again, err := p.Marshal()
		if err != nil || !bytes.Equal(again, data) {
			t.Errorf("%s: encodes as %x, %v", v.Name, again, err)
		}
	}
	for _, v := range invalid {
		p, err := provenance.Parse(unhex(t, v.Hex))
		if code, ok := wire.CodeOf(err); !ok || code != wire.Code(v.Error) {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Error)
		}
		if p != (provenance.Provenance{}) {
			t.Errorf("%s: a refused record returned content", v.Name)
		}
	}
}

func TestEveryField(t *testing.T) {
	t.Parallel()
	base, err := good().Value()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := provenance.FromValue(base); err != nil || p != good() {
		t.Fatalf("%+v, %v", p, err)
	}
	with := func(key uint64, value any) wire.Map {
		out := append(wire.Map{}, base...)
		for i := range out {
			if out[i].Key == any(key) {
				out[i].Value = value
				return out
			}
		}
		return append(out, wire.Pair{Key: key, Value: value})
	}
	check := func(label string, item any, want wire.Code) {
		t.Helper()
		_, err := provenance.FromValue(item)
		if code, ok := wire.CodeOf(err); !ok || code != want {
			t.Errorf("%s: %v, want %s", label, err, want)
		}
	}
	check("text", "none", wire.WrongRecord)
	check("another type", with(0, uint64(1)), wire.WrongRecord)
	check("version 2", with(1, uint64(2)), wire.UnsupportedVersion)
	check("an unknown field", with(7, "x"), wire.UnknownField)
	for i := range base[2:] {
		check("a missing field", append(append(wire.Map{}, base[:i+2]...), base[i+3:]...), wire.MissingField)
	}
	for _, key := range []uint64{2, 3, 5, 6} {
		for _, bad := range []any{"", strings.Repeat("x", 129), "a\nb", "\u0085", []byte("x"), uint64(1)} {
			check("a bad text", with(key, bad), wire.BadValue)
		}
	}
	for _, bad := range []any{uint64(wire.MaxTime + 1), wire.Negative(0), "0"} {
		check("a bad time", with(4, bad), wire.BadValue)
	}
}

func TestRefusalsOfOurOwnRecord(t *testing.T) {
	t.Parallel()
	for label, change := range map[string]func(*provenance.Provenance){
		"no who":            func(p *provenance.Provenance) { p.Who = "" },
		"a long what":       func(p *provenance.Provenance) { p.What = strings.Repeat("x", 129) },
		"a control in why":  func(p *provenance.Provenance) { p.Why = "x\x00" },
		"where not UTF-8":   func(p *provenance.Provenance) { p.Where = "\xff" },
		"when past the end": func(p *provenance.Provenance) { p.When = wire.MaxTime + 1 },
	} {
		p := good()
		change(&p)
		for _, f := range []func() (any, error){
			func() (any, error) { return p.Value() },
			func() (any, error) { return p.Marshal() },
		} {
			_, err := f()
			if code, ok := wire.CodeOf(err); !ok || code != wire.BadValue {
				t.Errorf("%s: %v", label, err)
			}
		}
	}
}

// An error names the field, never what a record holds.
func TestErrorsCarryNoContent(t *testing.T) {
	t.Parallel()
	const secret = "SENSITIVE-MARKER"
	p := good()
	p.Who, p.What, p.Where = secret, secret, secret
	p.Why = secret + "\n"
	if _, err := p.Marshal(); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("%v", err)
	}
	m, err := good().Value()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []wire.Pair{{Key: secret, Value: secret}, {Key: uint64(9), Value: secret}} {
		_, err := provenance.FromValue(append(append(wire.Map{}, m...), pair))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%v", err)
		}
	}
}

func TestLongestRecordFitsTheLimit(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", wire.MaxTextBytes)
	p := provenance.Provenance{Who: long, What: long, When: wire.MaxTime, Where: long, Why: long}
	data, err := p.Marshal()
	if err != nil || len(data) > provenance.Limit {
		t.Fatalf("%d bytes, %v", len(data), err)
	}
	if got, err := provenance.Parse(data); err != nil || got != p {
		t.Errorf("%+v, %v", got, err)
	}
	_, err = provenance.Parse(make([]byte, provenance.Limit+1))
	if code, _ := wire.CodeOf(err); code != wire.TooLarge {
		t.Errorf("over the limit: %v", err)
	}
}

// FuzzParse: whatever is accepted encodes to exactly the input.
func FuzzParse(f *testing.F) {
	valid, invalid := vectors(f)
	for _, v := range append(valid, invalid...) {
		f.Add(unhex(f, v.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := provenance.Parse(data)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok || p != (provenance.Provenance{}) {
				t.Fatalf("%x: %v, %+v", data, err, p)
			}
			return
		}
		again, err := p.Marshal()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted %x, which encodes as %x, %v", data, again, err)
		}
	})
}

// FuzzFromValue: a decoded item that is accepted is a valid record whatever the
// way it was written.
func FuzzFromValue(f *testing.F) {
	valid, invalid := vectors(f)
	for _, v := range append(valid, invalid...) {
		f.Add(unhex(f, v.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		item, err := wire.Decode(data, 4096)
		if err != nil {
			return
		}
		p, err := provenance.FromValue(item)
		if err != nil {
			return
		}
		again, err := p.Marshal()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted %x, which encodes as %x, %v", data, again, err)
		}
	})
}
