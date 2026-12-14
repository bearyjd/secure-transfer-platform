package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

// maxCredentialFile bounds a certificate or key file.
const maxCredentialFile = 1 << 20

// gatewayConfig is what a gateway takes from its appliance record. It takes the
// keys it trusts, its route and its limit from there and from nowhere else.
type gatewayConfig struct {
	route authorization.Route
	// drop is the name the receiver's certificate must carry: that of the drop
	// the route leads to.
	drop           mtls.DropName
	production     bool
	maxPackageSize uint64
	signers        wire.KeySet
}

// loadAppliance reads record 10 and applies docs/ACCEPTANCE.md section 5.4 to
// it.
func loadAppliance(path string) (gatewayConfig, error) {
	data, err := readFile(path, appliance.Limit)
	if err != nil {
		return gatewayConfig{}, fmt.Errorf("appliance file: %w", err)
	}
	record, err := appliance.Parse(data)
	if err != nil {
		return gatewayConfig{}, err
	}
	c := gatewayConfig{
		production:     record.Environment == appliance.Production,
		maxPackageSize: record.MaxPackageSize,
	}
	switch record.Role {
	case appliance.HighGateway:
		c.route, c.drop = authorization.High, mtls.HighDropName
	case appliance.LowGateway:
		c.route, c.drop = authorization.Low, mtls.LowDropName
	default:
		return gatewayConfig{}, errors.New("appliance record: the role is not a gateway's")
	}
	var keys []wire.TrustedKey
	for _, entry := range record.Trusted {
		if entry.Purpose != appliance.ManifestSigning {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return gatewayConfig{}, fmt.Errorf("appliance record: trusted key: %w", err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key})
	}
	if c.signers, err = wire.NewKeySet(keys); err != nil {
		return gatewayConfig{}, fmt.Errorf("appliance record: %w", err)
	}
	return c, nil
}

// loadClientFiles reads the four TLS files. Their form is judged by the client
// that is made from them.
func loadClientFiles(flags map[string]string) (mtls.ClientFiles, error) {
	var files mtls.ClientFiles
	for _, file := range []struct {
		flag string
		into *[]byte
	}{
		{"--server-ca", &files.ServerCA}, {"--server-cert", &files.ServerCert},
		{"--client-cert", &files.ClientCert}, {"--client-key", &files.ClientKey},
	} {
		data, err := readFile(flags[file.flag], maxCredentialFile)
		if err != nil {
			return mtls.ClientFiles{}, fmt.Errorf("%s: %w", file.flag, err)
		}
		*file.into = data
	}
	return files, nil
}

// readFile returns the content of a regular file, or of the file a link leads
// to, of at most limit bytes.
func readFile(path string, limit int) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Reading the files named is the purpose.
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			data, err = nil, closeErr
		}
	}()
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
