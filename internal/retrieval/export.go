package retrieval

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// The names of an export (docs/ACCEPTANCE.md section 12.2).
const (
	PackageName = "package.pkg"
	ReceiptName = "receipt.cose"
)

// Export is the bytes of one reading of each file of an export. Nothing in them
// is verified.
type Export struct {
	Package []byte
	Receipt []byte
}

// ExportReader reads an export.
type ExportReader interface {
	// Read returns the export at path. A refusal is EXPORT_INVALID.
	Read(path string) (Export, error)
}

// DirReader reads an export that is a directory. The zero value is ready.
type DirReader struct{}

// Read takes a directory that is not a link and holds exactly package.pkg and
// receipt.cose, each a regular file and not a link. It changes nothing. Of a
// file that is longer than the contract allows, one byte more than that is
// returned, so that its verification refuses it. Anything else, a file that
// cannot be read included, is EXPORT_INVALID.
func (DirReader) Read(path string) (Export, error) {
	export, err := readExport(path)
	if err != nil {
		return Export{}, wire.Refusef(ExportInvalid, "the export: %v", err)
	}
	return export, nil
}

func readExport(path string) (export Export, err error) {
	// A trailing separator or "." would follow a link at the end of the path.
	for len(path) > 1 && (strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.")) {
		path = path[:len(path)-1]
	}
	seen, err := os.Lstat(path)
	if err != nil {
		return Export{}, err
	}
	if !seen.IsDir() {
		return Export{}, errors.New("not a directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return Export{}, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if err := holdsTheTwo(root, seen); err != nil {
		return Export{}, err
	}
	if export.Receipt, err = readEntry(root, ReceiptName, receipts.ReceiptLimit); err != nil {
		return Export{}, fmt.Errorf("%s: %w", ReceiptName, err)
	}
	if export.Package, err = readEntry(root, PackageName, manifest.PackageLimit); err != nil {
		return Export{}, fmt.Errorf("%s: %w", PackageName, err)
	}
	return export, nil
}

// holdsTheTwo checks that the open directory is the one that was seen and that
// its entries are the two names of an export.
func holdsTheTwo(root *os.Root, seen os.FileInfo) (err error) {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	opened, err := dir.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(seen, opened) {
		return errors.New("the directory changed while it was opened")
	}
	// One more than the two is enough to refuse.
	names, err := dir.Readdirnames(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{PackageName, ReceiptName}) {
		return errors.New("it does not hold exactly the package and the receipt")
	}
	return nil
}

// readEntry reads at most limit+1 bytes of a regular file that is no link.
func readEntry(root *os.Root, name string, limit int) (data []byte, err error) {
	seen, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !seen.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	// Nothing waits for the writer of a pipe put there since.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(seen, opened) {
		return nil, errors.New("the file changed while it was opened")
	}
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}
