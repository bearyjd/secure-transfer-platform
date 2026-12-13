package retrieval_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/retrieval"
	"github.com/bearyjd/secure-transfer-platform/internal/retrieval/retrievaltest"
)

func configure(t testing.TB, w retrievaltest.World) retrieval.Trust {
	t.Helper()
	trust, err := retrieval.Configure(w.DropRecord(t, appliance.Test), w.ControlRecord(t, appliance.Test),
		[]byte(w.Identity.SecretText()))
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	return trust
}

// open verifies the receipt and opens the package.
func open(trust retrieval.Trust, pkg, receipt []byte) (retrieval.Opened, error) {
	r, err := trust.Receipts.VerifyReceipt(receipt)
	if err != nil {
		return retrieval.Opened{}, err
	}
	return trust.Packages.OpenPackage(pkg, r)
}

func refusedWith(t testing.TB, err error, code wire.Code) {
	t.Helper()
	if got, ok := wire.CodeOf(err); !ok || got != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func TestOpenedIsWhatWasSealed(t *testing.T) {
	w := retrievaltest.New(t)
	tr := w.Transfer(t, []byte("synthetic content"))
	pkg, receipt := w.Export(t, tr, tr.Sealed(t))
	got, err := open(configure(t, w), pkg, receipt)
	if err != nil {
		t.Fatal(err)
	}
	if got.TransferID != tr.ID || !bytes.Equal(got.Content, tr.Content) ||
		!bytes.Equal(got.Authorization, tr.Authorization) {
		t.Fatal("what was opened is not what was sealed")
	}
}

// The two refusals docs/ACCEPTANCE.md section 11 leaves to these tests, each
// under a manifest and a receipt that verify.
func TestSealedContentsThatAreRefused(t *testing.T) {
	w := retrievaltest.New(t)
	trust := configure(t, w)
	tr := w.Transfer(t, []byte("synthetic content"))
	right, err := crypto.Sum(tr.Content)
	if err != nil {
		t.Fatal(err)
	}
	wrong := right
	wrong[0] ^= 1
	sealed := tr.Sealed(t)
	for _, c := range []struct {
		name      string
		plaintext []byte
		code      wire.Code
	}{
		{"not CBOR", []byte{0xff}, wire.Malformed},
		{"cut short", sealed[:len(sealed)-1], wire.Malformed},
		{"bytes after it", append(bytes.Clone(sealed), 0), wire.Malformed},
		{"another record", tr.Authorization, wire.WrongRecord},
		{"an empty map", []byte{0xa0}, wire.WrongRecord},
		{"no content", tr.SealedAs(t, right, []byte{}), wire.BadValue},
		{"a wrong content digest", tr.SealedAs(t, wrong, tr.Content), wire.Inconsistent},
		{"other content than the digest's", tr.SealedAs(t, right, []byte("other")), wire.Inconsistent},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg, receipt := w.Export(t, tr, c.plaintext)
			got, err := open(trust, pkg, receipt)
			refusedWith(t, err, c.code)
			if got.Content != nil || got.Authorization != nil {
				t.Fatal("a refusal returns something of the package")
			}
		})
	}
}

func TestConfigureRefuses(t *testing.T) {
	w := retrievaltest.New(t)
	drop, control := w.DropRecord(t, appliance.Test), w.ControlRecord(t, appliance.Test)
	identity := w.Identity.SecretText()
	for _, c := range []struct {
		name                    string
		drop, control, identity []byte
		code                    wire.Code
	}{
		{"the records exchanged", control, drop, []byte(identity), retrieval.ConfigInvalid},
		{"a line end after the key", drop, control, []byte(identity + "\n"), retrieval.ConfigInvalid},
		{"no identity", drop, control, nil, retrieval.ConfigInvalid},
		{"a production drop", w.DropRecord(t, appliance.Production), control, []byte(identity),
			retrieval.ProductionRefused},
		{"a production control", drop, w.ControlRecord(t, appliance.Production), []byte(identity),
			retrieval.ProductionRefused},
		{"production and a bad identity", w.DropRecord(t, appliance.Production), control, nil,
			retrieval.ConfigInvalid},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := retrieval.Configure(c.drop, c.control, c.identity)
			refusedWith(t, err, c.code)
		})
	}
}

func TestExportDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "export")
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(retrieval.PackageName, []byte("p"))
	write(retrieval.ReceiptName, bytes.Repeat([]byte("r"), receipts.ReceiptLimit+100))
	got, err := retrieval.DirReader{}.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Package) != "p" || len(got.Receipt) != receipts.ReceiptLimit+1 {
		t.Fatalf("read %d and %d bytes", len(got.Package), len(got.Receipt))
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, link + "/", link + "/.", link + "/./", root, "",
		filepath.Join(dir, retrieval.PackageName)} {
		_, err := retrieval.DirReader{}.Read(path)
		refusedWith(t, err, retrieval.ExportInvalid)
	}
	write("third", nil)
	_, err = retrieval.DirReader{}.Read(dir)
	refusedWith(t, err, retrieval.ExportInvalid)
}

func FuzzConfigure(f *testing.F) {
	w := retrievaltest.New(f)
	drop, control := w.DropRecord(f, appliance.Test), w.ControlRecord(f, appliance.Test)
	identity := []byte(w.Identity.SecretText())
	f.Add(drop, control, identity)
	f.Add(control, drop, []byte("AGE-SECRET-KEY-1"))
	f.Add([]byte{}, []byte{0xa0}, []byte{})
	f.Fuzz(func(t *testing.T, drop, control, identity []byte) {
		trust, err := retrieval.Configure(drop, control, identity)
		if (err == nil) != (trust.Receipts != nil && trust.Packages != nil) {
			t.Fatalf("trust and error do not agree: %v", err)
		}
		if _, ok := wire.CodeOf(err); err != nil && !ok {
			t.Fatalf("a refusal without a code: %v", err)
		}
	})
}

func FuzzVerifyReceipt(f *testing.F) {
	w := retrievaltest.New(f)
	trust := configure(f, w)
	tr := w.Transfer(f, []byte("synthetic content"))
	_, receipt := w.Export(f, tr, tr.Sealed(f))
	f.Add(receipt)
	f.Add(receipt[:len(receipt)-1])
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := trust.Receipts.VerifyReceipt(data)
		if err == nil && !bytes.Equal(data, receipt) {
			t.Fatal("a receipt the drop did not sign was taken")
		}
		if err != nil && got != (receipts.Receipt{}) {
			t.Fatal("a refused receipt was returned")
		}
	})
}

func FuzzOpenPackage(f *testing.F) {
	w := retrievaltest.New(f)
	trust := configure(f, w)
	tr := w.Transfer(f, []byte("synthetic content"))
	pkg, receipt := w.Export(f, tr, tr.Sealed(f))
	verified, err := trust.Receipts.VerifyReceipt(receipt)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pkg)
	f.Add(pkg[:len(pkg)-1])
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := trust.Packages.OpenPackage(data, verified)
		if err == nil && !bytes.Equal(data, pkg) {
			t.Fatal("another package than the receipt's was opened")
		}
		if err != nil && (got.Content != nil || got.Authorization != nil) {
			t.Fatal("a refusal returns something of the package")
		}
	})
}

func FuzzDirReader(f *testing.F) {
	f.Add([]byte("p"), []byte("r"), "")
	f.Add([]byte{}, []byte{}, "third")
	f.Add([]byte("p"), []byte("r"), retrieval.PackageName)
	f.Fuzz(func(t *testing.T, pkg, receipt []byte, extra string) {
		dir := t.TempDir()
		for name, data := range map[string][]byte{retrieval.PackageName: pkg, retrieval.ReceiptName: receipt} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		third := false
		// Only a plain name of a new entry, so that nothing leaves the directory.
		if extra == filepath.Base(extra) && extra != "." && extra != ".." && extra != "/" {
			err := os.Mkdir(filepath.Join(dir, extra), 0o700)
			third = err == nil
		}
		got, err := retrieval.DirReader{}.Read(dir)
		if third {
			if !isRefusal(err) {
				t.Fatalf("a third entry was taken: %v", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(pkg, got.Package) || !bytes.HasPrefix(receipt, got.Receipt) {
			t.Fatal("other bytes than the files'")
		}
	})
}

func isRefusal(err error) bool {
	var refused *wire.Error
	return errors.As(err, &refused) && refused.Code == retrieval.ExportInvalid
}
