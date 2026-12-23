// Command demotool does for deploy/podman/demo.py what the demonstration of
// tests/end-to-end does inside its own process, and nothing else. No service of
// the appliance runs it.
//
//	demotool provenance --appliance <file> --authorization <file>
//	demotool read-label --appliance <file> --authorization <file> --picture <file> --out <new file>
//	demotool receipts   --drop HIGH|LOW --url <url> --server-ca <file> --server-cert <file>
//	                    --client-cert <file> --client-key <file>
//	demotool reach      --address <IP address>:<port>
//
// provenance verifies a signed authorization under the keys of the appliance
// file, which is CONTROL's own, and shows its five Ws. read-label reads the QR
// symbol of a label picture in software, at the place the printer package draws
// it: nothing is printed or scanned. receipts asks a drop for its receipts
// through the product's pinned client and prints them as served, unverified.
// reach says whether a TCP connection to the address opens.
//
// Exit status 0 is done, with one JSON line on standard output. 1 is a fault
// and 2 a usage error, with nothing there.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"encoding/base64"
	"encoding/json"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/printer"
)

const (
	// maxInput bounds a file that is read.
	maxInput = 4 << 20
	// maxAnswer bounds a drop's answer.
	maxAnswer = 4 << 20
	// reachTimeout and exchangeTimeout bound the two network commands.
	reachTimeout    = 5 * time.Second
	exchangeTimeout = 30 * time.Second
)

var errUsage = errors.New("usage: demotool provenance|read-label|receipts|reach [--name value]")

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	line, err := execute(ctx, args)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(line)
	}
	if err == nil {
		return 0
	}
	if _, writeErr := fmt.Fprintf(stderr, "demotool: %v\n", err); writeErr == nil && errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

// execute does one command and returns the line of its answer.
func execute(ctx context.Context, args []string) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	var names []string
	switch args[0] {
	case "provenance":
		names = []string{"--appliance", "--authorization"}
	case "read-label":
		names = []string{"--appliance", "--authorization", "--picture", "--out"}
	case "receipts":
		names = []string{"--drop", "--url", "--server-ca", "--server-cert", "--client-cert", "--client-key"}
	case "reach":
		names = []string{"--address"}
	default:
		return nil, errUsage
	}
	flags, err := parseFlags(args[1:], names)
	if err != nil {
		return nil, err
	}
	switch args[0] {
	case "provenance":
		return showProvenance(flags)
	case "read-label":
		return readLabel(flags)
	case "receipts":
		return receipts(ctx, flags)
	default:
		return reach(ctx, flags["--address"])
	}
}

// parseFlags requires each name once, with a value, and nothing else.
func parseFlags(args, names []string) (map[string]string, error) {
	known := map[string]bool{}
	for _, name := range names {
		known[name] = true
	}
	flags := map[string]string{}
	for ; len(args) >= 2; args = args[2:] {
		name, value := args[0], args[1]
		if _, twice := flags[name]; !known[name] || twice || value == "" {
			return nil, errUsage
		}
		flags[name] = value
	}
	if len(args) != 0 || len(flags) != len(names) {
		return nil, errUsage
	}
	return flags, nil
}

// issuers are the verification keys of the appliance file's own entries:
// CONTROL's, under CONTROL's name.
func issuers(path string) (wire.KeySet, error) {
	data, err := readFile(path)
	if err != nil {
		return wire.KeySet{}, err
	}
	config, err := appliance.Parse(data)
	if err != nil {
		return wire.KeySet{}, fmt.Errorf("appliance file: %w", err)
	}
	if config.Role != appliance.Control {
		return wire.KeySet{}, errors.New("the appliance file is not CONTROL's")
	}
	var own []wire.TrustedKey
	for _, entry := range config.Keys {
		if entry.Purpose != appliance.AuthorizationSigning {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return wire.KeySet{}, fmt.Errorf("appliance file: own key: %w", err)
		}
		own = append(own, wire.TrustedKey{ApplianceID: config.ApplianceID, Key: key})
	}
	if len(own) == 0 {
		return wire.KeySet{}, errors.New("the appliance file holds no authorization-signing key of its own")
	}
	keys, err := wire.NewKeySet(own)
	if err != nil {
		return wire.KeySet{}, fmt.Errorf("appliance file: %w", err)
	}
	return keys, nil
}

type shownProvenance struct {
	Who   string `json:"who"`
	What  string `json:"what"`
	When  uint64 `json:"when"`
	Where string `json:"where"`
	Why   string `json:"why"`
}

func showProvenance(flags map[string]string) (any, error) {
	keys, err := issuers(flags["--appliance"])
	if err != nil {
		return nil, err
	}
	envelope, err := readFile(flags["--authorization"])
	if err != nil {
		return nil, err
	}
	record, err := authorization.VerifyRecord(envelope, keys)
	if err != nil {
		return nil, fmt.Errorf("authorization: %w", err)
	}
	p := record.Provenance
	return shownProvenance{Who: p.Who, What: p.What, When: p.When, Where: p.Where, Why: p.Why}, nil
}

// readLabel writes the bytes the picture's symbol holds, only if they are the
// signed authorization the picture was drawn from. Where the symbol stands is
// taken from the printer package's own drawing of that record, as
// tests/end-to-end does (docs/requests/T-020.md).
func readLabel(flags map[string]string) (any, error) {
	keys, err := issuers(flags["--appliance"])
	if err != nil {
		return nil, err
	}
	envelope, err := readFile(flags["--authorization"])
	if err != nil {
		return nil, err
	}
	picture, err := readFile(flags["--picture"])
	if err != nil {
		return nil, err
	}
	drawn, err := printer.Render(envelope, keys)
	if err != nil {
		return nil, fmt.Errorf("draw the label again: %w", err)
	}
	text, err := symbolText(picture, drawn.SymbolArea())
	if err != nil {
		return nil, err
	}
	decoded, err := authorization.DecodeLabel(text)
	if err != nil {
		return nil, fmt.Errorf("the label's text: %w", err)
	}
	if !bytes.Equal(decoded, envelope) {
		return nil, errors.New("the label does not hold the signed authorization")
	}
	f, err := os.OpenFile(flags["--out"], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("--out: %w", err)
	}
	_, err = f.Write(decoded)
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("--out: %w", err)
	}
	return map[string]int{"bytes": len(decoded)}, nil
}

func symbolText(picture []byte, area image.Rectangle) (string, error) {
	// The size is judged before the pixels are made.
	size, err := png.DecodeConfig(bytes.NewReader(picture))
	if err != nil {
		return "", fmt.Errorf("the label picture: %w", err)
	}
	if size.Width > 4096 || size.Height > 4096 {
		return "", errors.New("the label picture is too large")
	}
	whole, err := png.Decode(bytes.NewReader(picture))
	if err != nil {
		return "", fmt.Errorf("the label picture: %w", err)
	}
	if area.Empty() || !area.In(whole.Bounds()) {
		return "", errors.New("the symbol's area is not in the picture")
	}
	part := image.NewGray(image.Rect(0, 0, area.Dx(), area.Dy()))
	draw.Draw(part, part.Bounds(), whole, area.Min, draw.Src)
	bitmap, err := gozxing.NewBinaryBitmapFromImage(part)
	if err != nil {
		return "", fmt.Errorf("the symbol: %w", err)
	}
	result, err := qrcode.NewQRCodeReader().Decode(bitmap,
		map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil {
		return "", fmt.Errorf("read the symbol: %w", err)
	}
	return result.GetText(), nil
}

func receipts(ctx context.Context, flags map[string]string) (any, error) {
	var drop mtls.DropName
	switch flags["--drop"] {
	case "HIGH":
		drop = mtls.HighDropName
	case "LOW":
		drop = mtls.LowDropName
	default:
		return nil, errUsage
	}
	if err := mtls.CheckProcess(); err != nil {
		return nil, err
	}
	var files mtls.ClientFiles
	for _, file := range []struct {
		flag string
		into *[]byte
	}{
		{"--server-ca", &files.ServerCA}, {"--server-cert", &files.ServerCert},
		{"--client-cert", &files.ClientCert}, {"--client-key", &files.ClientKey},
	} {
		data, err := readFile(flags[file.flag])
		if err != nil {
			return nil, err
		}
		*file.into = data
	}
	client, err := mtls.NewClient(flags["--url"], drop, files)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.URL()+"/v1/receipts", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	if err := errors.Join(err, response.Body.Close()); err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || len(body) > maxAnswer {
		return nil, fmt.Errorf("the drop answered status %d with %d bytes", response.StatusCode, len(body))
	}
	return parseReceipts(body)
}

type served struct {
	Receipts []string `json:"receipts"`
}

// parseReceipts requires a list of strict base64, and returns it as served.
func parseReceipts(body []byte) (served, error) {
	var list served
	if err := json.Unmarshal(body, &list); err != nil || list.Receipts == nil {
		return served{}, errors.New("the drop's answer holds no list of receipts")
	}
	for _, text := range list.Receipts {
		if _, err := base64.StdEncoding.Strict().DecodeString(text); err != nil {
			return served{}, errors.New("a receipt is not base64")
		}
	}
	return list, nil
}

type reached struct {
	Reached bool `json:"reached"`
	// Reason is why not, for a person.
	Reason string `json:"reason,omitempty"`
}

// reach opens one TCP connection to an address, never a name, and closes it.
func reach(ctx context.Context, address string) (any, error) {
	if _, err := netip.ParseAddrPort(address); err != nil {
		return nil, errUsage
	}
	ctx, cancel := context.WithTimeout(ctx, reachTimeout)
	defer cancel()
	connection, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return reached{Reason: err.Error()}, nil
	}
	if err := connection.Close(); err != nil {
		return nil, err
	}
	return reached{Reached: true}, nil
}

// readFile returns the content of a regular file of at most maxInput bytes.
func readFile(path string) (data []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // Reading the files named is the purpose.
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
	data, err = io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInput {
		return nil, errors.New("the file is too long")
	}
	return data, nil
}
