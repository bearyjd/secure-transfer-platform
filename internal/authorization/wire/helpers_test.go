package wire_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

type vectors struct {
	Valid, Invalid []struct {
		Name  string `json:"name"`
		Hex   string `json:"hex"`
		Error string `json:"error"`
	}
}

func goldenVectors(t testing.TB, name string) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/vectors/" + name + ".json") //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(v.Valid) < 3 || len(v.Invalid) < 3 {
		t.Fatalf("%s: %d valid and %d invalid vectors", name, len(v.Valid), len(v.Invalid))
	}
	return v
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

// wantCode fails unless err is a refusal with the code, or nil where the code
// is empty.
func wantCode(t testing.TB, label string, err error, want wire.Code) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("%s: refused: %v", label, err)
		}
		return
	}
	if got, ok := wire.CodeOf(err); !ok || got != want {
		t.Errorf("%s: %v, want %s", label, err, want)
	}
}
