package main

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/cmd/source/internal/journal"
	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
	"github.com/bearyjd/secure-transfer-platform/internal/ingestion"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

// The refusals of send that are SOURCE's own (docs/ACCEPTANCE.md section 10.5,
// provisional).
const (
	replayed         wire.Code = "REPLAYED"
	packageOverLimit wire.Code = "PACKAGE_OVER_LIMIT"
)

// accepted is the line of an accepted send or retry. It says that the run put
// the package in the flow directory and nothing more, and carries no
// provenance.
type accepted struct {
	Status              string `json:"status"`
	TransferID          string `json:"transfer_id"`
	Route               string `json:"route"`
	Flow                string `json:"flow"`
	Attempt             uint64 `json:"attempt"`
	Size                int    `json:"size"`
	PackageDigest       string `json:"package_digest"`
	AuthorizationDigest string `json:"authorization_digest"`
}

// authorized reads the authorization file and verifies it now: steps 1 to 3 of
// send and of retry. It returns the envelope byte for byte as given.
func authorized(a arguments, s setup) ([]byte, authorization.Record, error) {
	var none authorization.Record
	envelope, err := fileio.ReadCut(a.authorization, authorization.Limit)
	if err != nil {
		return nil, none, fmt.Errorf("the authorization file cannot be read: %w", err)
	}
	record, err := s.verifier.Verify(envelope)
	if err != nil {
		return nil, none, err
	}
	return envelope, record, nil
}

// send runs docs/ACCEPTANCE.md section 10.5.
func send(a arguments, s setup, sys system, state *journal.Journal) (any, error) {
	envelope, record, err := authorized(a, s)
	if err != nil {
		return nil, err
	}
	if err := unused(a.spool, state, record.TransferID); err != nil {
		return nil, err
	}
	// Steps 5 to 7: the policy's entry for the signed route.
	rule, err := s.policy.Release(record.Authorization)
	if err != nil {
		return nil, err
	}
	// Step 8.
	selection, err := s.recipients.Select(record.Route, rule.Promotable)
	if err != nil {
		return nil, err
	}
	// Steps 9 to 13. The digest in the package and the bytes encrypted come
	// from this one reading.
	content, err := ingestion.Take(a.ingest, a.item, s.config.MaxPackageSize)
	if err != nil {
		return nil, err
	}
	// Step 14.
	if err := flowReady(a.spool, sys, record.Route); err != nil {
		return nil, err
	}
	// Step 15.
	pkg, err := seal(s, record, envelope, content, selection)
	if err != nil {
		return nil, err
	}
	digest, err := crypto.Sum(pkg)
	if err != nil {
		return nil, fmt.Errorf("the package: %w", err)
	}
	// Reading and encrypting take time: an authorization that is no longer
	// valid is not recorded, and nothing of it is sent.
	if _, err := s.verifier.Verify(envelope); err != nil {
		return nil, err
	}
	entry := journal.Record{
		TransferID:          record.TransferID,
		Route:               record.Route,
		AuthorizationDigest: record.Digest,
		PackageDigest:       digest,
		Recipients:          selection.PublicKeys,
		Attempts:            1,
	}
	// From here on the id is used. Nothing is created in the spool before the
	// record is durable.
	if err := state.Create(entry, pkg); err != nil {
		return nil, err
	}
	path, stored, err := state.Package(entry)
	if err != nil {
		return nil, err
	}
	return write(a, s, sys, state, entry, path, len(stored))
}

// unused is step 4: the state holds no record of the transfer id, and neither
// flow directory shows it. A used id is refused whatever else is the same or
// different. Where it cannot be told, that is a fault.
func unused(spool string, state *journal.Journal, id authorization.TransferID) error {
	_, recorded, err := state.Load(id)
	if err != nil {
		return err
	}
	if recorded {
		return wire.Refusef(replayed, "the transfer id is recorded")
	}
	for _, route := range routing.Routes() {
		sight, _, err := routing.Look(spool, route, id)
		if err != nil {
			return err
		}
		if sight.Shows() {
			return wire.Refusef(replayed, "the spool shows the transfer id in the flow of route %s", route)
		}
	}
	return nil
}

// flowReady is step 14 of send and step 12 of retry: the CDS adapter's own check
// that the route's flow directory is there, is itself a directory and is apart
// from the other route's. SOURCE makes it before it records a transfer or an
// attempt, so that a refusal here uses no transfer id and counts no attempt. Its
// success promises nothing about a later moment: the adapter checks again when it
// writes. Nothing is queued and no other flow is tried.
func flowReady(spool string, sys system, route authorization.Route) error {
	if err := sys.checkFlow(spool, cds.Route(route)); err != nil {
		// A refusal keeps the adapter's code; anything else is a fault.
		return fmt.Errorf("the flow of route %s: %w", route, err)
	}
	return nil
}

// seal makes the package: the authorization, the content's digest and the
// content, encrypted to the selected recipients, under a manifest signed with
// the signing key. One that would be over the configured limit or the parser
// ceiling is refused.
//
// How the package is built is a cryptographic choice that a person has to
// confirm (docs/requests/T-006.md, item 3).
func seal(s setup, record authorization.Record, envelope, content []byte, to routing.Selection) ([]byte, error) {
	// A part that cannot be made for its size is over the limit too. Whatever
	// else fails here is a fault, so its code, if it has one, is not kept.
	failed := func(err error) ([]byte, error) {
		if errors.Is(err, manifest.ErrTooLarge) || errors.Is(err, crypto.ErrTooLarge) {
			return nil, wire.Refusef(packageOverLimit, "the package would be over the parser ceiling: %v", err)
		}
		return nil, fmt.Errorf("make the package: %s", err.Error())
	}
	sealed, err := manifest.Seal(envelope, content)
	if err != nil {
		return failed(err)
	}
	// The wrapper refuses a recipient that does not fit the signed route.
	ciphertext, err := crypto.Encrypt(to.Level(), sealed, to.Recipients)
	if err != nil {
		return failed(err)
	}
	now := s.clock().Unix()
	if now < 0 {
		return nil, errors.New("make the package: the clock is before 1970")
	}
	pkg, err := manifest.Build(manifest.Manifest{
		TransferID:          record.TransferID,
		Source:              s.config.ApplianceID,
		Route:               record.Route,
		AuthorizationDigest: record.Digest,
		ProcessedAt:         uint64(now),
		Recipients:          to.Sets,
	}, ciphertext, s.signer)
	if err != nil {
		return failed(err)
	}
	if uint64(len(pkg)) > s.config.MaxPackageSize {
		return nil, wire.Refusef(packageOverLimit, "the package is over the limit of %d bytes", s.config.MaxPackageSize)
	}
	// What is about to be recorded is checked as a receiver will check it, and
	// held to the authorization: on any doubt, nothing is sent.
	opened, err := manifest.Open(pkg, s.own)
	if err != nil {
		return nil, fmt.Errorf("check the package made: %s", err.Error())
	}
	if m := opened.Manifest; m.TransferID != record.TransferID || m.Route != record.Route ||
		m.AuthorizationDigest != record.Digest {
		return nil, errors.New("check the package made: it is not the authorization's")
	}
	return pkg, nil
}

// write is what follows the record, for send and retry alike: the crash points,
// the package into the flow of the recorded route, through the CDS adapter, the
// note that it was written, and the line.
//
// Only a retry asks the adapter to write although the flow's sent/ holds the
// transfer's name: the device has then taken an earlier copy. Nothing asks it to
// write a transfer that rejected/ holds, and a retry that the adapter refuses for
// that records the failure, as one that sees the rejection itself does
// (provisional, docs/requests/T-050.md).
//
// A refusal or a fault from here on leaves the record, with the attempt counted.
func write(a arguments, s setup, sys system, state *journal.Journal, entry journal.Record, path string, size int) (any, error) {
	id := entry.TransferID.String()
	flow, err := routing.Flow(entry.Route)
	if err != nil {
		return nil, fmt.Errorf("submit %s: %w", id, err)
	}
	if err := crash(a, sys, crashRecorded); err != nil {
		return nil, err
	}
	submitted, err := sys.submit(cds.Submission{
		Spool:          a.spool,
		Route:          cds.Route(entry.Route),
		TransferID:     id,
		Package:        path,
		Size:           uint64(size), //nolint:gosec // A length.
		MaxPackageSize: s.config.MaxPackageSize,
		AllowSent:      a.command == commandRetry,
	})
	if err != nil {
		var refusal *cds.Refusal
		if a.command == commandRetry && errors.As(err, &refusal) && refusal.Code == cds.CodeAlreadyRejected {
			entry.Failed = true
			if saveErr := state.Save(entry); saveErr != nil {
				// As text: what could not be recorded is a fault, not a refusal.
				return nil, fmt.Errorf("submit %s: %s; and that could not be recorded: %w", id, err.Error(), saveErr)
			}
		}
		// A refusal keeps the adapter's code; anything else is a fault.
		return nil, fmt.Errorf("submit %s: %w", id, err)
	}
	if submitted.TransferID != id || submitted.Flow != flow || submitted.Size != uint64(size) { //nolint:gosec // A length.
		return nil, fmt.Errorf("submit %s: the adapter answered for %q in %q with %d bytes",
			id, submitted.TransferID, submitted.Flow, submitted.Size)
	}
	if err := crash(a, sys, crashWritten); err != nil {
		return nil, err
	}
	entry.Written = entry.Attempts
	if err := state.Save(entry); err != nil {
		return nil, fmt.Errorf("%s is in %s, but that is not recorded: %w", id, flow, err)
	}
	return accepted{
		Status:              statusPending,
		TransferID:          id,
		Route:               string(entry.Route),
		Flow:                flow,
		Attempt:             entry.Attempts,
		Size:                size,
		PackageDigest:       hex.EncodeToString(entry.PackageDigest[:]),
		AuthorizationDigest: hex.EncodeToString(entry.AuthorizationDigest[:]),
	}, nil
}

// crash ends the process if the run was told to at this point.
func crash(a arguments, sys system, point string) error {
	if a.crashAt != point {
		return nil
	}
	if err := sys.die(); err != nil {
		return fmt.Errorf("crash point %s: %w", point, err)
	}
	return fmt.Errorf("crash point %s: the process did not end", point)
}
