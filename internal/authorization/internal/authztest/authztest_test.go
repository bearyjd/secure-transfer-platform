package authztest_test

import (
	"bytes"
	"testing"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// The helpers that the other tests of this package tree stand on keep their
// promises: a label always gives the same bytes, and different labels do not.
func TestHelpersAreDeterministic(t *testing.T) {
	t.Parallel()
	read := func(label string) []byte {
		b := make([]byte, 16)
		if _, err := authztest.Random(t, label).Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !bytes.Equal(read("a"), read("a")) || bytes.Equal(read("a"), read("b")) {
		t.Error("Random does not depend on its label alone")
	}
	a, b := authztest.Key(t, "a"), authztest.Key(t, "a")
	if !bytes.Equal(a.VerifyKey().Bytes(), b.VerifyKey().Bytes()) {
		t.Error("Key is not determined by its label")
	}
	public := a.VerifyKey().Bytes()
	if kid := authztest.KID(t, public); len(kid) != 16 || !bytes.Equal(kid, authztest.KID(t, public)) {
		t.Errorf("key identifier %x", kid)
	}
}

func TestRecordsOfTheHelpersDecode(t *testing.T) {
	t.Parallel()
	public := authztest.Key(t, "control").VerifyKey().Bytes()
	trusted := []wire.Map{authztest.TrustEntry(t, "control-01", "authorization-signing", public)}
	keys := []wire.Map{authztest.KeyEntry(t, "recipient-high", public)}
	record := authztest.Appliance("source-01", "SOURCE", "test", keys, trusted)
	data := authztest.Encode(t, record)
	if _, err := wire.Decode(data, 4096); err != nil {
		t.Fatalf("an appliance record of the helpers: %v", err)
	}
	changed := authztest.With(record, 3, "CONTROL")
	if got, _ := changed.Get(3); got != "CONTROL" || len(changed) != len(record) {
		t.Errorf("With: %v", changed)
	}
	if got, _ := record.Get(3); got != "SOURCE" {
		t.Error("With changed its argument")
	}
	added := authztest.With(record, 99, uint64(1))
	if len(added) != len(record)+1 {
		t.Errorf("With did not add a key: %v", added)
	}
	removed := authztest.Without(record, 8)
	if _, ok := removed.Get(8); ok || len(removed) != len(record)-1 {
		t.Errorf("Without: %v", removed)
	}
	envelope := authztest.Sign(t, authztest.Authorization(1, 2), authztest.Key(t, "control"))
	if _, err := wire.Decode(envelope, 1024); err != nil {
		t.Errorf("Sign: %v", err)
	}
	source := authztest.Source(t, "test", "control-01", authztest.Key(t, "control"))
	if _, err := wire.Decode(source, 4096); err != nil {
		t.Errorf("Source: %v", err)
	}
}

func FuzzRandom(f *testing.F) {
	f.Add("")
	f.Add("control")
	f.Fuzz(func(t *testing.T, label string) {
		first, second := make([]byte, 32), make([]byte, 32)
		_, _ = authztest.Random(t, label).Read(first)
		_, _ = authztest.Random(t, label).Read(second)
		if !bytes.Equal(first, second) {
			t.Fatalf("label %q gave two streams", label)
		}
	})
}

func FuzzKey(f *testing.F) {
	f.Add("control")
	f.Fuzz(func(t *testing.T, label string) {
		a, b := authztest.Key(t, label), authztest.Key(t, label)
		if !bytes.Equal(a.VerifyKey().Bytes(), b.VerifyKey().Bytes()) {
			t.Fatalf("label %q gave two keys", label)
		}
	})
}

func FuzzKID(f *testing.F) {
	f.Add(authztest.Key(f, "control").VerifyKey().Bytes())
	f.Fuzz(func(t *testing.T, public []byte) {
		if len(public) != 32 {
			return // the helper stops the test on a key of another size
		}
		first, second := authztest.KID(t, public), authztest.KID(t, public)
		if !bytes.Equal(first, second) || len(first) != 16 {
			t.Fatalf("key identifiers %x and %x", first, second)
		}
	})
}

func FuzzEntries(f *testing.F) {
	public := authztest.Key(f, "control").VerifyKey().Bytes()
	f.Add("control-01", "authorization-signing", public)
	f.Add("gateway-01", "recipient-high", public)
	f.Fuzz(func(t *testing.T, appliance, purpose string, public []byte) {
		if len(public) != 32 {
			return
		}
		trust := authztest.TrustEntry(t, appliance, purpose, public)
		key := authztest.KeyEntry(t, purpose, public)
		if len(trust) != len(key)+1 {
			t.Fatalf("a trust entry of %d pairs for a key entry of %d", len(trust), len(key))
		}
		if !utf8.ValidString(appliance) || !utf8.ValidString(purpose) {
			return // the encoder takes valid text alone
		}
		if _, err := wire.Encode(authztest.Appliance("source-01", "SOURCE", "test", []wire.Map{key}, []wire.Map{trust})); err != nil {
			t.Fatalf("encode: %v", err)
		}
	})
}

func FuzzAppliance(f *testing.F) {
	f.Add("source-01", "SOURCE", "test")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, id, role, environment string) {
		record := authztest.Appliance(id, role, environment, nil, nil)
		if got, _ := record.Get(2); got != id {
			t.Fatalf("the id is %v, want %q", got, id)
		}
		if got, _ := record.Get(3); got != role {
			t.Fatalf("the role is %v, want %q", got, role)
		}
	})
}
