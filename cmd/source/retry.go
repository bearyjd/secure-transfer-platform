package main

import (
	"errors"
	"fmt"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/cmd/source/internal/journal"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/policy"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

// The refusals of retry (docs/ACCEPTANCE.md section 10.6, provisional).
const (
	notSent               wire.Code = "NOT_SENT"
	authorizationMismatch wire.Code = "AUTHORIZATION_MISMATCH"
	transferFailed        wire.Code = "TRANSFER_FAILED"
	packageStale          wire.Code = "PACKAGE_STALE"
	attemptsExhausted     wire.Code = "ATTEMPTS_EXHAUSTED"
	alreadyPending        wire.Code = "ALREADY_PENDING"
)

// retry runs docs/ACCEPTANCE.md section 10.6: the recorded package, byte for
// byte, into the recorded route's flow again. It encrypts nothing, signs
// nothing and reads no file to be sent. A retry is a person's action: SOURCE
// never makes one by itself.
//
// What a retry sends is a cryptographic choice that a person has to confirm
// (docs/requests/T-006.md, item 4).
func retry(a arguments, s setup, sys system, state *journal.Journal) (any, error) {
	envelope, record, err := authorized(a, s)
	if err != nil {
		return nil, err
	}
	// Steps 4 and 5.
	entry, recorded, err := state.Load(record.TransferID)
	if err != nil {
		return nil, err
	}
	if !recorded {
		return nil, wire.Refusef(notSent, "no record of the transfer id")
	}
	if entry.AuthorizationDigest != record.Digest {
		return nil, wire.Refusef(authorizationMismatch, "the transfer was recorded with another authorization")
	}
	// The same envelope asks for the same route.
	if entry.Route != record.Route {
		return nil, errors.New("the record's route is not the authorization's")
	}
	// Step 6.
	if err := notRejected(a.spool, state, entry); err != nil {
		return nil, err
	}
	// Steps 7 to 9, by the policy of this run.
	rule, err := s.policy.Release(record.Authorization)
	if err != nil {
		return nil, err
	}
	path, pkg, err := state.Package(entry)
	if err != nil {
		return nil, err
	}
	// Step 10.
	if err := current(s, rule, entry, pkg); err != nil {
		return nil, err
	}
	// Step 11.
	if entry.Attempts >= rule.MaxAttempts || entry.Attempts >= journal.MaxAttempts {
		return nil, wire.Refusef(attemptsExhausted, "%d attempt(s) made, the policy allows %d",
			entry.Attempts, rule.MaxAttempts)
	}
	// Step 12.
	if err := flowReady(a.spool, sys, entry.Route); err != nil {
		return nil, err
	}
	// Step 13, and the second look for a rejection.
	if err := free(a.spool, state, entry); err != nil {
		return nil, err
	}
	// An authorization that is no longer valid by now spends no attempt.
	if _, err := s.verifier.Verify(envelope); err != nil {
		return nil, err
	}
	entry.Attempts++
	// The attempt is durable before anything is created in the spool, so that
	// the limit holds across kills.
	if err := state.Save(entry); err != nil {
		return nil, err
	}
	return write(a, s, sys, state, entry, path, len(pkg))
}

// notRejected is step 6: the record does not say that the transfer failed, and
// the recorded route's flow directory, where it is one, shows no rejection.
func notRejected(spool string, state *journal.Journal, entry journal.Record) error {
	if entry.Failed {
		return wire.Refusef(transferFailed, "the transfer is recorded as failed")
	}
	sight, _, err := routing.Look(spool, entry.Route, entry.TransferID)
	if err != nil {
		return err
	}
	if sight.Rejected {
		return fail(state, entry)
	}
	return nil
}

// fail records durably that the device rejected the transfer, and only then
// refuses (provisional, docs/requests/T-006.md, item 11).
func fail(state *journal.Journal, entry journal.Record) error {
	entry.Failed = true
	if err := state.Save(entry); err != nil {
		return fmt.Errorf("the transfer was rejected, and that could not be recorded: %w", err)
	}
	return wire.Refusef(transferFailed, "the device rejected the transfer")
}

// current is step 10: the recorded package is what the present appliance file
// and policy would make. One that is not is refused with PACKAGE_STALE, and
// never rebuilt.
func current(s setup, rule policy.Rule, entry journal.Record, pkg []byte) error {
	stale := func(format string, a ...any) error { return wire.Refusef(packageStale, format, a...) }
	// Its manifest verifies under one of the appliance's own manifest keys, and
	// names this appliance as its source.
	opened, err := manifest.Open(pkg, s.own)
	switch code, _ := wire.CodeOf(err); {
	case code == wire.UntrustedKey:
		return stale("its signing key is not one of the appliance's")
	case code == wire.IssuerMismatch:
		return stale("its source is not this appliance")
	case err != nil:
		// The bytes have the recorded digest, so this is a fault.
		return fmt.Errorf("the recorded package: %s", err.Error())
	}
	m := opened.Manifest
	if m.TransferID != entry.TransferID || m.Route != entry.Route ||
		m.AuthorizationDigest != entry.AuthorizationDigest {
		return errors.New("the recorded package is not the recorded transfer's")
	}
	// Who it would be encrypted to now.
	selection, err := s.recipients.Select(entry.Route, rule.Promotable)
	if code, _ := wire.CodeOf(err); code == routing.NoRecipient {
		return stale("a level it needs has no recipient key")
	}
	if err != nil {
		return err
	}
	if !slices.Equal(m.Recipients, selection.Sets) {
		return stale("its recipient sets are not what they would be now")
	}
	if !slices.Equal(entry.Recipients, selection.PublicKeys) {
		return stale("its recipient keys are not those that would be used now")
	}
	if uint64(len(pkg)) > s.config.MaxPackageSize {
		return stale("it is over the limit of %d bytes", s.config.MaxPackageSize)
	}
	return nil
}

// free is step 13: the recorded route's flow directory holds nothing under the
// transfer's name. The device may move a pending package to rejected/ at any
// moment, so rejected/ is looked at once more, after the look for a pending one.
// One in sent/ does not stop a retry. A flow directory that is gone since step 12
// is refused, and one that cannot be looked into is a fault.
func free(spool string, state *journal.Journal, entry journal.Record) error {
	flow, err := routing.OpenFlow(spool, entry.Route)
	if err != nil {
		return err
	}
	// One look, which looks for the pending package first.
	sight, err := flow.Look(entry.TransferID)
	if err := errors.Join(err, flow.Close()); err != nil {
		return err
	}
	if sight.Pending {
		return wire.Refusef(alreadyPending, "the package is pending")
	}
	if sight.Rejected {
		return fail(state, entry)
	}
	return nil
}
