package receiptstest_test

import (
	"bytes"
	"testing"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

// The packages and bundles that the helpers make are what the receipts package
// accepts, and the keys are new every time.
func TestTheHelpersMakeWhatTheLibraryAccepts(t *testing.T) {
	manifestKey, receiptKey, promotionKey := receiptstest.Key(t), receiptstest.Key(t), receiptstest.Key(t)
	if bytes.Equal(manifestKey.VerifyKey().Bytes(), receiptKey.VerifyKey().Bytes()) {
		t.Error("two keys are one")
	}
	if len(receiptstest.Trust(receiptstest.Source, manifestKey)) != 1 {
		t.Error("Trust holds more or less than the one key")
	}
	if receiptstest.ID(1) == receiptstest.ID(2) {
		t.Error("two ids are one")
	}
	pkg := receiptstest.Package(t, manifestKey, receiptstest.ID(1), "LOW", []string{"LOW"}, []byte("synthetic ciphertext"))
	opened, err := receipts.OpenPackage(pkg, receiptstest.KeySet(t, receiptstest.Source, manifestKey))
	if err != nil || opened.Manifest.TransferID != receiptstest.ID(1) {
		t.Fatalf("OpenPackage: %v", err)
	}
	wrongSize := receiptstest.PackageOfSize(t, manifestKey, receiptstest.ID(1), "LOW", []string{"LOW"}, []byte("synthetic ciphertext"), 3)
	if _, err := receipts.OpenPackage(wrongSize, receiptstest.KeySet(t, receiptstest.Source, manifestKey)); err != nil {
		if _, ok := wire.CodeOf(err); !ok {
			t.Errorf("a package of the wrong size: %v", err)
		}
	}
	bundle := receiptstest.Bundle(t, manifestKey, receiptKey, promotionKey, pkg)
	if len(bundle.Package) == 0 || len(bundle.Receipt) == 0 || len(bundle.Promotion) == 0 {
		t.Errorf("a bundle with a part missing: %d, %d, %d", len(bundle.Package), len(bundle.Receipt), len(bundle.Promotion))
	}
}

func FuzzTrust(f *testing.F) {
	f.Add(receiptstest.Source)
	f.Add("")
	f.Fuzz(func(t *testing.T, appliance string) {
		trusted := receiptstest.Trust(appliance, receiptstest.Key(t))
		if len(trusted) != 1 || trusted[0].ApplianceID != appliance {
			t.Fatalf("Trust(%q) = %+v", appliance, trusted)
		}
	})
}

func FuzzKeySet(f *testing.F) {
	f.Add(receiptstest.Source)
	f.Add(receiptstest.HighDrop)
	f.Fuzz(func(t *testing.T, appliance string) {
		if !wire.ValidApplianceID(appliance) {
			return // the helper stops the test on a name no appliance has
		}
		key := receiptstest.Key(t)
		set := receiptstest.KeySet(t, appliance, key)
		if _, err := wire.NewKeySet(receiptstest.Trust(appliance, key)); err != nil {
			t.Fatalf("a set that the helper made and the library refuses: %v", err)
		}
		_ = set
	})
}

// Package makes a package that opens under its own key and names the route,
// the recipients and the ciphertext it was given.
func FuzzPackage(f *testing.F) {
	f.Add("LOW", "LOW", []byte("synthetic ciphertext"), uint64(20))
	f.Add("HIGH", "HIGH", []byte("x"), uint64(1))
	f.Add("LOW", "", []byte(nil), uint64(0))
	f.Fuzz(func(t *testing.T, route, recipient string, ciphertext []byte, size uint64) {
		if !utf8.ValidString(route) || !utf8.ValidString(recipient) || len(route) > 32 || len(recipient) > 32 {
			return // a manifest holds valid text alone, and the helper stops the test on one over its limit
		}
		key := receiptstest.Key(t)
		var pkg []byte
		if size == uint64(len(ciphertext)) {
			pkg = receiptstest.Package(t, key, receiptstest.ID(5), route, []string{recipient}, ciphertext)
		} else {
			pkg = receiptstest.PackageOfSize(t, key, receiptstest.ID(5), route, []string{recipient}, ciphertext, size)
		}
		if len(pkg) == 0 {
			t.Fatal("an empty package")
		}
		opened, err := receipts.OpenPackage(pkg, receiptstest.KeySet(t, receiptstest.Source, key))
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("a refusal without a code: %v", err)
			}
			return
		}
		if opened.Manifest.TransferID != receiptstest.ID(5) {
			t.Fatalf("the transfer id is %v", opened.Manifest.TransferID)
		}
	})
}

// Bundle of a package that opens makes a bundle with all three parts, and of
// no other package, stops the test, so only packages that open are given.
func FuzzBundle(f *testing.F) {
	key := receiptstest.Key(f)
	f.Add([]byte("synthetic ciphertext"))
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, ciphertext []byte) {
		pkg := receiptstest.Package(t, key, receiptstest.ID(7), "LOW", []string{"LOW"}, ciphertext)
		if _, err := receipts.OpenPackage(pkg, receiptstest.KeySet(t, receiptstest.Source, key)); err != nil {
			return
		}
		b := receiptstest.Bundle(t, key, receiptstest.Key(t), receiptstest.Key(t), pkg)
		if !bytes.Equal(b.Package, pkg) || len(b.Receipt) == 0 || len(b.Promotion) == 0 {
			t.Fatalf("a bundle with a part missing")
		}
	})
}
