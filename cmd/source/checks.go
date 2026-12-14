package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/bearyjd/secure-transfer-platform/cmd/source/internal/journal"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/policy"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

// The refusals of a whole run that are SOURCE's own (docs/ACCEPTANCE.md section
// 10.2, provisional). CONFIG_INVALID and TEST_CLOCK_REFUSED are
// internal/authorization's.
const (
	testHookRefused   wire.Code = "TEST_HOOK_REFUSED"
	testPolicyRefused wire.Code = "TEST_POLICY_REFUSED"
	stateUnavailable  wire.Code = "STATE_UNAVAILABLE"
	spoolUnavailable  wire.Code = "SPOOL_UNAVAILABLE"
	ingestUnavailable wire.Code = "INGEST_UNAVAILABLE"
)

// setup is what a run that passed the checks on the whole run works with.
type setup struct {
	config appliance.Config
	// clock gives the time every check of this run uses.
	clock    func() time.Time
	verifier *authorization.Verifier
	// recipients are the keys packages may be encrypted to.
	recipients routing.Keys
	// own are the appliance's own manifest-signing keys, to verify its packages
	// with.
	own wire.KeySet
	// signer signs manifests. Only send has it.
	signer crypto.SigningKey
	// policy is the release policy. Status has none.
	policy policy.Policy
}

// prepare runs the checks on the whole run, in the order of docs/ACCEPTANCE.md
// section 10.2, and reads what they pass. It changes nothing.
func prepare(a arguments, sys system) (setup, error) {
	s, record, err := configure(a, sys)
	if err != nil {
		return setup{}, err
	}
	// Step 2, which NewVerifier makes: a production appliance takes no clock a
	// person chose.
	if a.now != nil {
		chosen := *a.now
		s.clock = func() time.Time { return chosen }
	}
	s.verifier, err = authorization.NewVerifier(record, authorization.Clock{Now: s.clock, Test: a.now != nil})
	if err != nil {
		return setup{}, err
	}
	production := s.config.Environment == appliance.Production
	if a.crashAt != "" && production {
		return setup{}, wire.Refusef(testHookRefused, "a production appliance takes no crash point")
	}
	if a.command != commandStatus {
		if s.policy, err = readPolicy(a.policy); err != nil {
			return setup{}, err
		}
		// The only policy form is a test form, so a production appliance
		// releases nothing by it (D-13 is open).
		if s.config.Environment != appliance.Development && s.config.Environment != appliance.Test {
			return setup{}, wire.Refusef(testPolicyRefused, "this appliance takes no test policy")
		}
	}
	if err := directory(a.state, stateUnavailable); err != nil {
		return setup{}, err
	}
	if err := directory(a.spool, spoolUnavailable); err != nil {
		return setup{}, err
	}
	apart := routing.Directories(a.spool)
	if a.command == commandSend {
		if err := directory(a.ingest, ingestUnavailable); err != nil {
			return setup{}, err
		}
		apart = append(apart, a.ingest)
	}
	// Beyond the table of section 10.2 (provisional, docs/requests/T-050.md):
	// nothing SOURCE keeps may land in the spool, where the adapter alone puts a
	// package, or in the ingest directory, which SOURCE only reads.
	if err := stateApart(a.state, apart); err != nil {
		return setup{}, err
	}
	return s, nil
}

// configure is step 1: the appliance file and, for send, the signing key.
// Everything it refuses is CONFIG_INVALID. It also returns the appliance
// record's bytes.
//
// Which keys SOURCE accepts is a cryptographic choice that a person has to
// confirm (docs/requests/T-006.md, items 3 and 5).
func configure(a arguments, sys system) (setup, []byte, error) {
	// The cause is kept as text only, so that the code of a failed contract step
	// is not taken for the answer.
	invalid := func(cause error) (setup, []byte, error) {
		return setup{}, nil, wire.Refusef(authorization.ConfigInvalid, "%v", cause)
	}
	record, err := readFile(a.appliance, appliance.Limit)
	if err != nil {
		return invalid(fmt.Errorf("the appliance file: %w", err))
	}
	s := setup{clock: sys.now}
	if s.config, err = appliance.Parse(record); err != nil {
		return invalid(err)
	}
	// It refuses a record that is not a SOURCE's, and one with an
	// authorization-signing key that internal/crypto does not accept.
	if _, err := authorization.NewVerifier(record, authorization.Clock{Now: sys.now}); err != nil {
		return invalid(err)
	}
	if s.recipients, err = routing.ReadKeys(s.config); err != nil {
		return invalid(err)
	}
	if s.own, err = ownKeys(s.config); err != nil {
		return invalid(err)
	}
	if a.command == commandSend {
		if s.signer, err = signingKey(a.signingKey, s.config); err != nil {
			return invalid(err)
		}
	}
	return s, record, nil
}

// ownKeys are the appliance's own manifest-signing keys that can verify a
// signature. One that cannot is left out: nothing it is said to have signed is
// then taken as this appliance's.
func ownKeys(config appliance.Config) (wire.KeySet, error) {
	var keys []wire.TrustedKey
	for _, entry := range config.Keys {
		if entry.Purpose != appliance.ManifestSigning {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			continue
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: config.ApplianceID, Key: key})
	}
	return wire.NewKeySet(keys)
}

// signingKey reads the seed of one of the appliance's own manifest-signing keys:
// exactly 32 bytes.
func signingKey(path string, config appliance.Config) (crypto.SigningKey, error) {
	seed, err := readFile(path, crypto.SeedSize)
	if err != nil {
		return crypto.SigningKey{}, fmt.Errorf("the signing key file: %w", err)
	}
	key, err := crypto.NewSigningKey(seed)
	if err != nil {
		return crypto.SigningKey{}, fmt.Errorf("the signing key file: %w", err)
	}
	public := key.VerifyKey().Bytes()
	if !slices.ContainsFunc(config.Keys, func(entry appliance.KeyEntry) bool {
		return entry.Purpose == appliance.ManifestSigning && bytes.Equal(entry.PublicKey[:], public)
	}) {
		return crypto.SigningKey{}, errors.New("the signing key is not one of the appliance's manifest-signing keys")
	}
	return key, nil
}

// readPolicy is step 4: the policy file can be read and has its form.
func readPolicy(path string) (policy.Policy, error) {
	data, err := readFile(path, policy.Limit)
	if err != nil {
		return policy.Policy{}, wire.Refusef(policy.Invalid, "the policy file: %v", err)
	}
	return policy.Parse(data)
}

// directory refuses, with the code, a path that is not an existing directory. It
// may be reached through a symbolic link. Nothing is created.
func directory(path string, refusal wire.Code) error {
	info, err := os.Stat(path)
	if err != nil {
		return wire.Refusef(refusal, "not an existing directory: %v", err)
	}
	if !info.IsDir() {
		return wire.Refusef(refusal, "not a directory")
	}
	return nil
}

// stateApart refuses, with STATE_UNAVAILABLE, a state directory that is one of
// the others, lies under one or holds one, as the system resolves their names:
// links followed, and ".." taken from where they lead. A name among the others
// that leads to no directory shares nothing. Where it cannot be told, that is a
// fault. Nothing is created.
//
// It follows directories upwards. It does not see that a directory under one of
// them is mounted somewhere else as well, and it speaks of this moment only.
func stateApart(state string, others []string) error {
	own, err := os.Stat(state)
	if err != nil {
		return fmt.Errorf("look at the state directory: %w", err)
	}
	for _, other := range others {
		info, err := os.Stat(other)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			continue
		}
		if err != nil {
			return fmt.Errorf("look at %q: %w", other, err)
		}
		if !info.IsDir() {
			continue
		}
		under, err := within(state, info)
		if err != nil {
			return err
		}
		holds, err := within(other, own)
		if err != nil {
			return err
		}
		if under || holds {
			return wire.Refusef(stateUnavailable, "the state directory is not apart from %q", other)
		}
	}
	return nil
}

// within reports whether the directory at path is dir or lies under it.
func within(path string, dir fs.FileInfo) (bool, error) {
	here, err := os.Stat(path)
	if err != nil {
		return false, fmt.Errorf("look at %q: %w", path, err)
	}
	for {
		if os.SameFile(here, dir) {
			return true, nil
		}
		// The path is not cleaned: the system, not the text, says what is above
		// a directory. One too long to be followed ends the walk with an error.
		path += "/.."
		above, err := os.Stat(path)
		if err != nil {
			return false, fmt.Errorf("look at %q: %w", path, err)
		}
		// Only the root is above itself.
		if os.SameFile(above, here) {
			return false, nil
		}
		here = above
	}
}

// openState opens and locks the state directory.
func openState(path string) (*journal.Journal, error) {
	return journal.Open(path)
}

// readFile returns the content of a regular file, or of the file a link leads
// to, up to one byte more than limit: whoever judges the content sees that it is
// over.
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
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}
