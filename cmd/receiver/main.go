// Command receiver is HIGH-DROP or LOW-DROP, by its appliance file: it takes
// packages over mutual TLS, stores or quarantines them, and signs collection
// receipts (docs/ACCEPTANCE.md section 7). It connects to nothing.
//
//	receiver serve --appliance <file> --signing-key <file> --state <dir>
//	               --listen <address> --tls-cert <file> --tls-key <file>
//	               --client-ca <file> --gateway-cert <file> --management-cert <file>
//	               [--promotion-cert <file>] [--promotion-outbox <dir>]
//	               [--now <seconds>]
//	receiver export --appliance <file> --state <dir> --transfer <id>
//	                --out <new dir>
//
// Export is offline: it listens nowhere, reads the state and writes nothing
// under it, and copies one collected package and its receipt to a new
// directory (section 12). It decrypts nothing.
//
// A start that is refused prints {"code":"<CODE>"} and exits 3 without having
// listened. Once listening it prints one readiness line and exits 0 on
// SIGTERM. Exit status 2 is a usage error and 1 any other fault.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/api"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/storage"
)

const (
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3

	// maxPEM bounds a certificate or a TLS key file.
	maxPEM = 64 << 10
)

// The codes of a refused start (docs/ACCEPTANCE.md section 7.1).
const (
	configInvalid     = "CONFIG_INVALID"
	testClockRefused  = "TEST_CLOCK_REFUSED"
	stateUnavailable  = "STATE_UNAVAILABLE"
	outboxUnavailable = "OUTBOX_UNAVAILABLE"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	status := run(ctx, os.Args[1:], environment{
		stdout: os.Stdout, stderr: os.Stderr, clock: time.Now, random: crypto.Random(),
		listen: func(ctx context.Context, address string) (net.Listener, error) {
			return new(net.ListenConfig).Listen(ctx, "tcp", address)
		},
	})
	stop()
	os.Exit(status)
}

// environment is what a run takes from its surroundings.
type environment struct {
	stdout, stderr io.Writer
	clock          func() time.Time
	random         io.Reader
	listen         func(ctx context.Context, address string) (net.Listener, error)
}

// refusal is a start that is refused with a code.
type refusal struct {
	code  string
	cause error
}

func (r *refusal) Error() string { return r.code + ": " + r.cause.Error() }

func refuse(code string, cause error) error { return &refusal{code: code, cause: cause} }

// run starts the receiver, serves until ctx ends and returns the exit status.
func run(ctx context.Context, args []string, env environment) int {
	options, err := parseArguments(args)
	if err != nil {
		_, _ = fmt.Fprintf(env.stderr, "receiver: %v\n", err)
		return exitUsage
	}
	if options.command == exportCommand {
		err = export(options, env)
	} else {
		err = serve(ctx, options, env)
	}
	var refused *refusal
	switch {
	case err == nil:
		return 0
	case errors.As(err, &refused):
		_, _ = fmt.Fprintf(env.stderr, "receiver: %v\n", err)
		if err := printLine(env.stdout, map[string]any{"code": refused.code}); err != nil {
			_, _ = fmt.Fprintf(env.stderr, "receiver: %v\n", err)
			return exitFault
		}
		return exitRefused
	default:
		_, _ = fmt.Fprintf(env.stderr, "receiver: %v\n", err)
		return exitFault
	}
}

// The commands.
const (
	serveCommand  = "serve"
	exportCommand = "export"
)

// options are a command and its flags. An absent flag is not in the map.
type options struct {
	command string
	flags   map[string]string
	// now is the --now, nil when absent.
	now *uint64
}

// parseArguments reads a command and its flags, each --name value, none
// twice. Anything else is a usage error.
func parseArguments(args []string) (options, error) {
	known := map[string]map[string]bool{
		serveCommand: {
			"--appliance": true, "--signing-key": true, "--state": true, "--listen": true, "--tls-cert": true,
			"--tls-key": true, "--client-ca": true, "--gateway-cert": true, "--management-cert": true,
			"--promotion-cert": true, "--promotion-outbox": true, "--now": true,
		},
		exportCommand: {"--appliance": true, "--state": true, "--transfer": true, "--out": true},
	}
	if len(args) == 0 || known[args[0]] == nil {
		return options{}, errors.New("usage: receiver serve|export [--name value]")
	}
	o := options{command: args[0], flags: map[string]string{}}
	for rest := args[1:]; len(rest) > 0; rest = rest[2:] {
		name := rest[0]
		if !known[o.command][name] {
			return options{}, fmt.Errorf("an argument that is no flag of %s", o.command)
		}
		if len(rest) < 2 {
			return options{}, fmt.Errorf("%s has no value", name)
		}
		if _, twice := o.flags[name]; twice {
			return options{}, fmt.Errorf("%s is given twice", name)
		}
		o.flags[name] = rest[1]
	}
	if text, ok := o.flags["--now"]; ok {
		n, err := strconv.ParseUint(text, 10, 64)
		if err != nil || n > wire.MaxTime || strconv.FormatUint(n, 10) != text {
			return options{}, errors.New("--now is not seconds since 1970 in plain decimal")
		}
		o.now = &n
	}
	return o, nil
}

// serve runs the checks of section 7.1 in their order, and then serves until
// ctx ends.
func serve(ctx context.Context, o options, env environment) error {
	if err := mtls.CheckProcess(); err != nil {
		return refuse(configInvalid, err)
	}
	s, err := configure(o) // step 1
	if err != nil {
		return refuse(configInvalid, err)
	}
	return s.start(ctx, o, env)
}

// start runs steps 2 to 4 on what step 1 made, opens the state and serves.
func (s setup) start(ctx context.Context, o options, env environment) error {
	if o.now != nil && s.appliance.Environment == appliance.Production { // step 2
		return refuse(testClockRefused, errors.New("a production appliance takes no --now"))
	}
	state := o.flags["--state"]
	if err := directory(state); err != nil { // step 3
		return refuse(stateUnavailable, err)
	}
	outboxDir, low := o.flags["--promotion-outbox"]
	if low { // step 4
		if err := directory(outboxDir); err != nil {
			return refuse(outboxUnavailable, err)
		}
		// Before the state is opened, which removes from it.
		if err := apart(state, outboxDir); err != nil {
			return refuse(outboxUnavailable, err)
		}
	}
	store, err := storage.Open(state, s.inspect)
	if err != nil {
		return refuse(stateUnavailable, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			_, _ = fmt.Fprintf(env.stderr, "receiver: %v\n", err)
		}
	}()
	config := s.api
	if low {
		if config.Outbox, err = storage.OpenOutbox(outboxDir); err != nil {
			return refuse(outboxUnavailable, err)
		}
	}
	config.Store, config.Role, config.Clock, config.Random = store, mtls.Role, env.clock, env.random
	config.Now = func() (uint64, error) {
		if o.now != nil {
			return *o.now, nil
		}
		seconds := env.clock().Unix()
		if seconds < 0 || seconds > wire.MaxTime {
			return 0, errors.New("the system clock is outside the contract's times")
		}
		return uint64(seconds), nil
	}
	config.Report = func(err error) { _, _ = fmt.Fprintf(env.stderr, "receiver: %v\n", err) }
	handler, err := api.New(config)
	if err != nil {
		return err
	}
	listener, err := env.listen(ctx, o.flags["--listen"])
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	ready := map[string]any{"ready": true, "address": listener.Addr().String()}
	if err := printLine(env.stdout, ready); err != nil {
		return errors.Join(err, listener.Close())
	}
	return stopped(ctx, s.server.Serve(ctx, listener, handler))
}

// stopped judges how serving ended. A receiver told to stop exits 0, also when
// a request outlived the grace period and had its connection closed: nothing
// was answered to it, and what is not committed is not claimed.
func stopped(ctx context.Context, err error) error {
	if ctx.Err() != nil && errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

// setup is what step 1 makes of the files.
type setup struct {
	appliance appliance.Config
	server    *mtls.Server
	// api is the handler's configuration, all but what comes with the state.
	api     api.Config
	inspect func(envelope []byte) (storage.Receipt, error)
}

// serverMaker is mtls.NewServer, or what a test puts in its place.
type serverMaker func(drop mtls.DropName, files mtls.ServerFiles) (*mtls.Server, error)

// configure is step 1: the appliance file, the signing key, the certificate and
// key files, the address, the flags the role requires and refuses, and the
// distinct role keys.
func configure(o options) (setup, error) { return configureWith(o, mtls.NewServer) }

func configureWith(o options, newServer serverMaker) (setup, error) {
	required := []string{"--appliance", "--signing-key", "--state", "--listen", "--tls-cert", "--tls-key",
		"--client-ca", "--gateway-cert", "--management-cert"}
	if err := o.require(required...); err != nil {
		return setup{}, err
	}
	var s setup
	var err error
	if s.appliance, err = readAppliance(o.flags["--appliance"]); err != nil {
		return setup{}, err
	}
	collection, own, ok := dropPurposes(s.appliance.Role)
	if !ok {
		return setup{}, errors.New("the appliance is not a drop")
	}
	var refused []string
	// The drop whose name the server certificate has to carry. Only the
	// appliance's role says it, never a flag or a certificate.
	var drop mtls.DropName
	if s.appliance.Role == appliance.HighDrop {
		drop = mtls.HighDropName
		required, refused = []string{"--promotion-cert"}, []string{"--promotion-outbox"}
	} else {
		drop = mtls.LowDropName
		required, refused = []string{"--promotion-outbox"}, []string{"--promotion-cert"}
	}
	if err := o.require(required...); err != nil {
		return setup{}, fmt.Errorf("%s: %w", s.appliance.Role, err)
	}
	for _, name := range refused {
		if _, given := o.flags[name]; given {
			return setup{}, fmt.Errorf("%s does not take %s", s.appliance.Role, name)
		}
	}
	if err := checkAddress(o.flags["--listen"]); err != nil {
		return setup{}, fmt.Errorf("--listen: %w", err)
	}
	if err := s.keys(o, collection, own); err != nil {
		return setup{}, err
	}
	if s.server, err = tlsServer(o, drop, newServer); err != nil {
		return setup{}, err
	}
	return s, nil
}

// readAppliance reads the record 10 that --appliance names.
func readAppliance(path string) (appliance.Config, error) {
	record, err := fileio.ReadAtMost(path, appliance.Limit)
	if err != nil {
		return appliance.Config{}, fmt.Errorf("--appliance: %w", err)
	}
	return appliance.Parse(record)
}

// dropPurposes is what a drop of the role collects, and the purpose of its own
// receipt keys. ok is false for a role that is no drop.
func dropPurposes(role string) (collection, own string, ok bool) {
	switch role {
	case appliance.HighDrop:
		return receipts.High, appliance.ReceiptSigningHigh, true
	case appliance.LowDrop:
		return receipts.Low, appliance.ReceiptSigningLow, true
	}
	return "", "", false
}

// trustedKey is a trusted entry as a verification key.
func trustedKey(e appliance.TrustEntry) (wire.TrustedKey, error) {
	key, err := crypto.NewVerifyKey(e.Algorithm, e.PublicKey[:])
	if err != nil {
		return wire.TrustedKey{}, fmt.Errorf("a trusted %s key: %w", e.Purpose, err)
	}
	return wire.TrustedKey{ApplianceID: e.ApplianceID, Key: key}, nil
}

// ownKeys are the record's own keys of the purpose, to verify with.
func ownKeys(record appliance.Config, purpose string) ([]wire.TrustedKey, error) {
	var keys []wire.TrustedKey
	for _, e := range record.Keys {
		if e.Purpose != purpose {
			continue
		}
		key, err := crypto.NewVerifyKey(e.Algorithm, e.PublicKey[:])
		if err != nil {
			return nil, fmt.Errorf("an own %s key: %w", e.Purpose, err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: record.ApplianceID, Key: key})
	}
	return keys, nil
}

// ownReceiptKeys trusts the keys as those of the collection's receipts.
func ownReceiptKeys(collection string, keys []wire.TrustedKey) (receipts.ReceiptKeys, error) {
	if collection == receipts.High {
		return receipts.NewReceiptKeys(keys, nil)
	}
	return receipts.NewReceiptKeys(nil, keys)
}

// inspectReceipts is how the store reads a receipt: one counts only if it
// verifies under an own receipt key.
func inspectReceipts(keys receipts.ReceiptKeys) func(envelope []byte) (storage.Receipt, error) {
	return func(envelope []byte) (storage.Receipt, error) {
		r, err := receipts.OpenReceipt(envelope, keys)
		if err != nil {
			return storage.Receipt{}, err
		}
		role := storage.Direct
		if r.Ingest == receipts.Promoted {
			role = storage.Promoted
		}
		return storage.Receipt{
			TransferID: r.TransferID.String(), Collected: r.Outcome == receipts.Collected,
			Manifest: hex.EncodeToString(r.ManifestDigest[:]), Role: role, Outcome: outcomeOf(r),
		}, nil
	}
}

// outcomeOf is the store's word for what a receipt says, zero if it has none.
func outcomeOf(r receipts.Receipt) storage.Outcome {
	switch {
	case r.Outcome == receipts.Collected:
		return storage.Collected
	case r.Outcome == receipts.Duplicate:
		return storage.Duplicate
	case r.Outcome == receipts.Quarantined && r.Reason == "CONFLICT":
		return storage.Conflict
	case r.Outcome == receipts.Quarantined && r.Reason == string(wire.Inconsistent):
		return storage.Mismatch
	}
	return 0
}

// keys takes the keys the receiver trusts from its appliance record and nowhere
// else, and its signing key, which must be one of the record's own receipt keys.
func (s *setup) keys(o options, collection, own string) error {
	trusted := map[string][]wire.TrustedKey{}
	for _, e := range s.appliance.Trusted {
		// A drop's record trusts only purposes a drop verifies with.
		key, err := trustedKey(e)
		if err != nil {
			return err
		}
		trusted[e.Purpose] = append(trusted[e.Purpose], key)
	}
	ownList, err := ownKeys(s.appliance, own)
	if err != nil {
		return err
	}
	seed, err := fileio.ReadAtMost(o.flags["--signing-key"], crypto.SeedSize)
	if err != nil {
		return fmt.Errorf("--signing-key: %w", err)
	}
	signing, err := crypto.NewSigningKey(seed)
	if err != nil {
		return fmt.Errorf("--signing-key: %w", err)
	}
	kid, err := signing.VerifyKey().KeyID()
	if err != nil {
		return fmt.Errorf("--signing-key: %w", err)
	}
	listed := false
	for _, k := range ownList {
		other, err := k.Key.KeyID()
		if err != nil {
			return fmt.Errorf("an own %s key: %w", own, err)
		}
		listed = listed || other == kid
	}
	if !listed {
		return fmt.Errorf("--signing-key is not an own %s key of the appliance", own)
	}

	manifest, err := wire.NewKeySet(trusted[appliance.ManifestSigning])
	if err != nil {
		return fmt.Errorf("the manifest-signing keys: %w", err)
	}
	s.api = api.Config{
		ApplianceID: s.appliance.ApplianceID, Collection: collection,
		MaxPackageSize: s.appliance.MaxPackageSize, SigningKey: signing, Manifest: manifest,
	}
	ownReceipts, err := ownReceiptKeys(collection, ownList)
	if err != nil {
		return err
	}
	if collection == receipts.High {
		promotion, err := wire.NewKeySet(trusted[appliance.PromotionSigning])
		if err != nil {
			return fmt.Errorf("the promotion-signing keys: %w", err)
		}
		// Only LOW receipt keys: a HIGH collection in a bundle is untrusted.
		low, err := receipts.NewReceiptKeys(nil, trusted[appliance.ReceiptSigningLow])
		if err != nil {
			return err
		}
		s.api.Bundle = &receipts.BundleTrust{
			Destination: s.appliance.ApplianceID, Manifest: manifest, Promotion: promotion, Receipt: low,
		}
	}
	s.inspect = inspectReceipts(ownReceipts)
	return nil
}

// tlsServer reads the certificate and key files and makes the server of the
// drop. newServer refuses a certificate that does not name that drop alone.
// Issuer, host and validity are judged at each connection, not here.
func tlsServer(o options, drop mtls.DropName, newServer serverMaker) (*mtls.Server, error) {
	read := func(name string) ([]byte, error) {
		data, err := fileio.ReadAtMost(o.flags[name], maxPEM)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return data, nil
	}
	roles := map[string]string{api.Gateway: "--gateway-cert", api.Management: "--management-cert"}
	if drop == mtls.HighDropName {
		roles[api.Promotion] = "--promotion-cert"
	}
	files := mtls.ServerFiles{Roles: map[string][]byte{}}
	var err error
	if files.Certificate, err = read("--tls-cert"); err != nil {
		return nil, err
	}
	if files.Key, err = read("--tls-key"); err != nil {
		return nil, err
	}
	if files.ClientCA, err = read("--client-ca"); err != nil {
		return nil, err
	}
	for role, name := range roles {
		if files.Roles[role], err = read(name); err != nil {
			return nil, err
		}
	}
	return newServer(drop, files)
}

func (o options) require(names ...string) error {
	var missing []string
	for _, name := range names {
		if o.flags[name] == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	return nil
}

// checkAddress accepts <IP address>:<port> and nothing else: no name that
// would be resolved, and no empty host that would listen on every address.
func checkAddress(address string) error {
	parsed, err := netip.ParseAddrPort(address)
	if err != nil || parsed.Addr().Zone() != "" {
		return errors.New("not <IP address>:<port>")
	}
	return nil
}

func directory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("not a directory")
	}
	return nil
}

// apart refuses a state directory and an outbox of which one is, or lies in,
// the other (provisional, docs/requests/T-080.md). Opening the state removes
// what lies in its tmp/, entries still to be promoted among it if the outbox is
// there. What each path leads to is compared, links followed. A bind mount
// below either directory is not seen.
func apart(state, outbox string) error {
	for _, pair := range [][2]string{{outbox, state}, {state, outbox}} {
		inside, err := within(pair[0], pair[1])
		if err != nil {
			return fmt.Errorf("--state and --promotion-outbox: %w", err)
		}
		if inside {
			return errors.New("--state and --promotion-outbox are not apart: one is, or lies in, the other")
		}
	}
	return nil
}

// within says whether the directory at inner is the one at outer or lies below
// it. It goes up from inner by "..", which the system resolves from where a
// path leads, until a directory is its own parent. A path that grows too long
// for the system is an error.
func within(inner, outer string) (bool, error) {
	target, err := os.Stat(outer)
	if err != nil {
		return false, err
	}
	here, err := os.Stat(inner)
	if err != nil {
		return false, err
	}
	for path := inner; ; {
		if os.SameFile(here, target) {
			return true, nil
		}
		path += "/.."
		up, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		if os.SameFile(up, here) {
			return false, nil
		}
		here = up
	}
}

// printLine writes one JSON object and one newline.
func printLine(w io.Writer, object map[string]any) error {
	line, err := json.Marshal(object)
	if err != nil {
		return fmt.Errorf("output: %w", err)
	}
	if _, err := w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	return nil
}
