package main

// The offline export of docs/ACCEPTANCE.md section 12, provisional
// (docs/requests/T-150.md). What it writes is ciphertext and a signed record;
// it opens no connection and writes nothing under --state.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/storage"
)

// The codes of a refused export, beside configInvalid, stateUnavailable and
// those of the verification order (section 12.1).
const (
	productionRefused = "PRODUCTION_REFUSED"
	badTransferID     = "BAD_TRANSFER_ID"
	outputExists      = "OUTPUT_EXISTS"
	outputUnavailable = "OUTPUT_UNAVAILABLE"
	notCollected      = "NOT_COLLECTED"
	receiptMismatch   = "RECEIPT_MISMATCH"
)

// exportKeys are what export verifies with.
type exportKeys struct {
	receipts receipts.ReceiptKeys
	manifest wire.KeySet
}

// export runs the checks of section 12.1 in their order, writes the two files
// and says what they are.
func export(o options, env environment) error {
	record, keys, err := exportConfiguration(o) // step 1
	if err != nil {
		return refuse(configInvalid, err)
	}
	if record.Environment == appliance.Production { // step 2
		return refuse(productionRefused, errors.New("a production appliance exports nothing"))
	}
	id, err := receipts.ParseID(o.flags["--transfer"]) // step 3
	if err != nil {
		return refuse(badTransferID, err)
	}
	// Cleaned, so that what is checked is what is read, and so that a link
	// written with a slash after it is still seen as a link.
	state, out := filepath.Clean(o.flags["--state"]), newName(o.flags["--out"])
	if err := directory(state); err != nil { // step 4
		return refuse(stateUnavailable, err)
	}
	if err := checkOutput(state, out); err != nil { // steps 5 and 6
		return err
	}
	source, err := storage.OpenReader(state, inspectReceipts(keys.receipts)) // step 7
	if err != nil {
		return refuse(stateUnavailable, err)
	}
	pkg, receipt, line, err := collected(source, id, keys) // steps 8 to 11
	if err != nil {
		return err
	}
	if err := write(out, pkg, receipt); err != nil {
		return err
	}
	return printLine(env.stdout, line)
}

// exportConfiguration reads the drop's record and the keys of it that export
// verifies with: its own receipt keys and the trusted manifest-signing keys. It
// reads no signing key.
func exportConfiguration(o options) (appliance.Config, exportKeys, error) {
	fail := func(err error) (appliance.Config, exportKeys, error) { return appliance.Config{}, exportKeys{}, err }
	if err := o.require("--appliance", "--state", "--transfer", "--out"); err != nil {
		return fail(err)
	}
	record, err := readAppliance(o.flags["--appliance"])
	if err != nil {
		return fail(err)
	}
	collection, own, ok := dropPurposes(record.Role)
	if !ok {
		return fail(errors.New("the appliance is not a drop"))
	}
	ownList, err := ownKeys(record, own)
	if err != nil {
		return fail(err)
	}
	var keys exportKeys
	if keys.receipts, err = ownReceiptKeys(collection, ownList); err != nil {
		return fail(err)
	}
	var manifest []wire.TrustedKey
	for _, e := range record.Trusted {
		if e.Purpose != appliance.ManifestSigning {
			continue
		}
		key, err := trustedKey(e)
		if err != nil {
			return fail(err)
		}
		manifest = append(manifest, key)
	}
	if keys.manifest, err = wire.NewKeySet(manifest); err != nil {
		return fail(fmt.Errorf("the manifest-signing keys: %w", err))
	}
	return record, keys, nil
}

// newName drops the slashes after a name, which say only that it is to be a
// directory. The root keeps its one.
func newName(path string) string {
	if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
		return trimmed
	}
	return path
}

// checkOutput is steps 5 and 6: out names nothing, the directory that is to
// hold it exists, and it does not lie in the state. The state cannot lie in
// what is not there yet.
func checkOutput(state, out string) error {
	_, err := os.Lstat(out)
	if err == nil {
		return refuse(outputExists, errors.New("--out is there already"))
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return refuse(outputUnavailable, err)
	}
	// Not filepath.Dir, which drops ".." before the system can follow a link.
	parent, name := filepath.Split(out)
	if name == "." || name == ".." {
		return refuse(outputUnavailable, errors.New("--out is no name of a new directory"))
	}
	if parent == "" {
		parent = "."
	}
	info, err := os.Stat(parent)
	if err != nil {
		return refuse(outputUnavailable, err)
	}
	if !info.IsDir() {
		return refuse(outputUnavailable, errors.New("what is to hold --out is not a directory"))
	}
	inside, err := within(parent, state)
	if err != nil {
		return refuse(outputUnavailable, err)
	}
	if inside {
		return refuse(outputUnavailable, errors.New("--out lies in --state"))
	}
	return nil
}

// collected is steps 8 to 11: the package of the id, verified, with the receipt
// that is of it, and the line that says what they are. The bytes returned are
// the ones checked.
func collected(source storage.PackageSource, id receipts.ID, keys exportKeys) (pkg, receipt []byte,
	line map[string]any, err error,
) {
	pkg, receipt, err = source.Collected(id.String())
	if errors.Is(err, storage.ErrNotCollected) {
		return nil, nil, nil, refuse(notCollected, err)
	}
	if err != nil {
		return nil, nil, nil, refuse(stateUnavailable, err)
	}
	opened, err := receipts.OpenPackage(pkg, keys.manifest)
	if err != nil {
		code, ok := wire.CodeOf(err)
		if !ok {
			return nil, nil, nil, err
		}
		return nil, nil, nil, refuse(string(code), err)
	}
	r, err := receipts.OpenReceipt(receipt, keys.receipts)
	if err != nil {
		return nil, nil, nil, refuse(stateUnavailable, err)
	}
	m := opened.Manifest
	if r.Outcome != receipts.Collected || r.TransferID != id || m.TransferID != id || r.OriginalRoute != m.Route ||
		r.AuthorizationDigest != m.AuthorizationDigest || r.ManifestDigest != m.Digest ||
		r.CiphertextDigest != m.CiphertextDigest {
		return nil, nil, nil, refuse(receiptMismatch, errors.New("the receipt is not of the stored package"))
	}
	digest, err := crypto.Sum(pkg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the package digest: %w", err)
	}
	return pkg, receipt, map[string]any{
		"transfer_id": id.String(), "route": r.OriginalRoute, "collection": r.Collection, "ingest": r.Ingest,
		"package_digest": hex.EncodeToString(digest[:]),
	}, nil
}

// write makes --out. A run that could not make it is refused; one that made it
// and cannot say it is stored is a fault.
func write(out string, pkg, receipt []byte) error {
	err := storage.Export(out, pkg, receipt)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, storage.ErrUnsynced):
		return err
	}
	if _, statErr := os.Lstat(out); statErr == nil {
		return refuse(outputExists, err)
	}
	return refuse(outputUnavailable, err)
}
