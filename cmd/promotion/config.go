package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// maxPEM bounds a certificate or a TLS key file.
const maxPEM = 64 << 10

// config is what step 1 makes of the files and flags. The keys come from the
// appliance record and from nowhere else.
type config struct {
	applianceID    string
	production     bool
	maxPackageSize uint64
	// destination is HIGH-DROP's appliance id, written into each promotion
	// record.
	destination string
	// manifest are the keys trusted to sign manifests, lowReceipts this
	// appliance's own keys that sign LOW receipts, and promotion its own keys
	// that sign promotion records.
	manifest    wire.KeySet
	lowReceipts receipts.ReceiptKeys
	promotion   wire.KeySet
	signing     crypto.SigningKey
	// sender reaches the one HIGH-DROP.
	sender sender
}

// configure is step 1 of docs/ACCEPTANCE.md section 8.2: the appliance file,
// the signing key, the destination, the mode, the URL and the certificate and
// key files. It opens no connection.
func configure(o options, env environment) (config, error) {
	err := o.require("--appliance", "--signing-key", "--outbox", "--state", "--destination", "--mode",
		"--high-drop", "--server-ca", "--server-cert", "--client-cert", "--client-key")
	if err != nil {
		return config{}, err
	}
	data, err := readFile(o.flags["--appliance"], appliance.Limit)
	if err != nil {
		return config{}, fmt.Errorf("--appliance: %w", err)
	}
	record, err := appliance.Parse(data)
	if err != nil {
		return config{}, err
	}
	if record.Role != appliance.LowDrop {
		return config{}, errors.New("the appliance is not LOW-DROP")
	}
	c := config{
		applianceID:    record.ApplianceID,
		production:     record.Environment == appliance.Production,
		maxPackageSize: record.MaxPackageSize,
		destination:    o.flags["--destination"],
	}
	if !wire.ValidApplianceID(c.destination) || c.destination == c.applianceID {
		return config{}, errors.New("--destination is not the appliance id of another appliance")
	}
	// Manual and selective promotion are not implemented (D-17).
	if o.flags["--mode"] != receipts.Automatic {
		return config{}, errors.New("--mode: the one mode implemented is AUTOMATIC")
	}
	if err := c.keys(record, o.flags["--signing-key"]); err != nil {
		return config{}, err
	}
	var files mtls.ClientFiles
	for _, file := range []struct {
		flag string
		into *[]byte
	}{
		{"--server-ca", &files.ServerCA}, {"--server-cert", &files.ServerCert},
		{"--client-cert", &files.ClientCert}, {"--client-key", &files.ClientKey},
	} {
		if *file.into, err = readFile(o.flags[file.flag], maxPEM); err != nil {
			return config{}, fmt.Errorf("%s: %w", file.flag, err)
		}
	}
	// The route of what this program sends ends at HIGH-DROP: no flag, file or
	// answer chooses the name the server's certificate must carry.
	if c.sender, err = env.connect(o.flags["--high-drop"], mtls.HighDropName, files); err != nil {
		return config{}, fmt.Errorf("--high-drop: %w", err)
	}
	return c, nil
}

// openRecord gives what a promotion record says if it verifies under an own
// promotion key.
func (c config) openRecord(envelope []byte) (receipts.Promotion, error) {
	return receipts.OpenPromotion(envelope, c.promotion)
}

// keys takes the keys the program verifies with from the record, and the
// signing key from its file: it must be one of the record's own promotion keys.
func (c *config) keys(record appliance.Config, signingKeyFile string) error {
	var manifest, lowReceipts, promotion []wire.TrustedKey
	use := func(into *[]wire.TrustedKey, applianceID string, e appliance.KeyEntry) error {
		key, err := crypto.NewVerifyKey(e.Algorithm, e.PublicKey[:])
		if err != nil {
			return fmt.Errorf("a %s key: %w", e.Purpose, err)
		}
		*into = append(*into, wire.TrustedKey{ApplianceID: applianceID, Key: key})
		return nil
	}
	for _, e := range record.Trusted {
		if e.Purpose != appliance.ManifestSigning {
			continue
		}
		if err := use(&manifest, e.ApplianceID, e.KeyEntry); err != nil {
			return err
		}
	}
	for _, e := range record.Keys {
		var into *[]wire.TrustedKey
		switch e.Purpose {
		case appliance.ReceiptSigningLow:
			into = &lowReceipts
		case appliance.PromotionSigning:
			into = &promotion
		default:
			continue
		}
		if err := use(into, record.ApplianceID, e); err != nil {
			return err
		}
	}
	var err error
	if c.manifest, err = wire.NewKeySet(manifest); err != nil {
		return fmt.Errorf("the manifest-signing keys: %w", err)
	}
	// Only LOW receipt keys, and only this appliance's own.
	if c.lowReceipts, err = receipts.NewReceiptKeys(nil, lowReceipts); err != nil {
		return err
	}
	if c.promotion, err = wire.NewKeySet(promotion); err != nil {
		return fmt.Errorf("the promotion-signing keys: %w", err)
	}

	seed, err := readFile(signingKeyFile, crypto.SeedSize)
	if err != nil {
		return fmt.Errorf("--signing-key: %w", err)
	}
	if c.signing, err = crypto.NewSigningKey(seed); err != nil {
		return fmt.Errorf("--signing-key: %w", err)
	}
	kid, err := c.signing.VerifyKey().KeyID()
	if err != nil {
		return fmt.Errorf("--signing-key: %w", err)
	}
	for _, k := range promotion {
		own, err := k.Key.KeyID()
		if err != nil {
			return fmt.Errorf("an own promotion-signing key: %w", err)
		}
		if own == kid {
			return nil
		}
	}
	return errors.New("--signing-key is not an own promotion-signing key of the appliance")
}

// readFile returns the content of a regular file, or of the file a link leads
// to, of at most limit bytes.
func readFile(path string, limit int) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Reading the files named is the purpose.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err = io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("longer than %d bytes", limit)
	}
	return data, nil
}
