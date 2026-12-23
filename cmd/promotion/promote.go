package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// The line of a run (docs/ACCEPTANCE.md section 8.5). Each array is there when
// empty, and in ascending order, since the entries are taken in that order.
type report struct {
	// Acknowledged are the transfers HIGH-DROP said, in this run, it took.
	Acknowledged []sent `json:"acknowledged"`
	// Pending are the transfers still queued after an attempt of this run.
	Pending    []pending `json:"pending"`
	Ineligible []entry   `json:"ineligible"`
	Refused    []entry   `json:"refused"`
}

type sent struct {
	TransferID    string `json:"transfer_id"`
	PackageDigest string `json:"package_digest"`
}

type pending struct {
	TransferID    string `json:"transfer_id"`
	PackageDigest string `json:"package_digest"`
	Code          string `json:"code"`
}

type entry struct {
	Name string    `json:"name"`
	Code wire.Code `json:"code"`
}

func newReport() report {
	return report{Acknowledged: []sent{}, Pending: []pending{}, Ineligible: []entry{}, Refused: []entry{}}
}

// promote is one run. The checks on the whole run come in the order of
// docs/ACCEPTANCE.md section 8.2; no connection is opened and nothing is
// changed until all have passed.
func promote(ctx context.Context, o options, env environment) (done report, err error) {
	none := report{}
	if err := mtls.CheckProcess(); err != nil {
		return none, refuse(codeConfigInvalid, err)
	}
	c, err := configure(o, env) // step 1
	if err != nil {
		return none, refuse(codeConfigInvalid, err)
	}
	if o.now != nil && c.production { // step 2
		return none, refuse(codeTestClockRefused, errors.New("a production appliance takes no --now"))
	}
	outbox, stateDir := o.flags["--outbox"], o.flags["--state"]
	names, err := listOutbox(outbox) // step 3
	if err != nil {
		return none, refuse(codeOutboxUnavailable, err)
	}
	if err := apart(outbox, stateDir); err != nil { // step 4
		return none, refuse(codeStateUnavailable, err)
	}
	st, err := openState(stateDir, c.openRecord)
	if err != nil {
		return none, refuse(codeStateUnavailable, err)
	}
	defer func() { err = errors.Join(err, st.close()) }()

	done = newReport()
	// A fault with one entry does not keep the others from their attempt. One
	// with the state or with sending ends the run: nothing is sent that could
	// not first be stored.
	var faults []error
	for _, name := range names {
		found, err := c.examine(outbox, name, st.held)
		var no *rejected
		switch {
		case errors.As(err, &no):
			done.Refused = append(done.Refused, entry{Name: name, Code: no.code})
		case errors.Is(err, errIneligible):
			done.Ineligible = append(done.Ineligible, entry{Name: name, Code: receipts.NotEligible})
		case err != nil:
			faults = append(faults, fmt.Errorf("entry %q: %w", name, err))
		default:
			if err := c.forward(ctx, o, env, st, found, &done); err != nil {
				return none, errors.Join(append(faults, fmt.Errorf("transfer %s: %w", found.id, err))...)
			}
		}
	}
	if len(faults) > 0 {
		return none, errors.Join(faults...)
	}
	return done, nil
}

// forward gives a transfer whose entry passed in this run its one attempt,
// unless it is acknowledged already.
func (c config) forward(ctx context.Context, o options, env environment, st *state, found candidate,
	done *report) error {
	held, ok := st.held(found.id)
	if ok && held.acknowledged {
		return nil
	}
	sum, err := crypto.Sum(found.pkg)
	if err != nil {
		return fmt.Errorf("digest of the package: %w", err)
	}
	if !ok {
		envelope, err := c.record(o, env, found)
		if err != nil {
			return err
		}
		// Stored before the first attempt: a later one sends these bytes.
		if held, err = st.add(found.id, envelope); err != nil {
			return err
		}
	}
	bundle := receipts.Bundle{Package: found.pkg, Receipt: found.receipt, Promotion: held.envelope}
	// What HIGH-DROP will check is checked here first, as it will check it. A
	// failure is a defect of this program, and nothing is sent.
	if _, err := receipts.CheckBundle(bundle, c.trust()); err != nil {
		return fmt.Errorf("the bundle would be refused: %w", err)
	}
	body, err := bundle.Encode()
	if err != nil {
		return err
	}
	id, digest := found.id.String(), hex.EncodeToString(sum[:])
	code, err := c.attempt(ctx, body, id, digest)
	if err != nil {
		return err
	}
	if code != "" {
		done.Pending = append(done.Pending, pending{TransferID: id, PackageDigest: digest, Code: code})
		return nil
	}
	if err := st.acknowledge(found.id); err != nil {
		return err
	}
	done.Acknowledged = append(done.Acknowledged, sent{TransferID: id, PackageDigest: digest})
	return nil
}

// record signs the promotion record of a transfer: the digests are those of the
// originals, which are sent unchanged.
func (c config) record(o options, env environment, found candidate) ([]byte, error) {
	var now uint64
	if o.now != nil {
		now = *o.now
	} else {
		seconds := env.clock().Unix()
		if seconds < 0 || seconds > wire.MaxTime {
			return nil, errors.New("the system clock is outside the contract's times")
		}
		now = uint64(seconds)
	}
	return receipts.SignPromotion(receipts.Promotion{
		TransferID: found.id, Promoter: c.applianceID, Destination: c.destination, Mode: receipts.Automatic,
		PromotedAt: now, AuthorizationDigest: found.manifest.AuthorizationDigest,
		ManifestDigest: found.manifest.Digest, LowReceiptDigest: found.lowReceiptDigest,
	}, c.signing)
}

// trust is HIGH-DROP's check of a bundle as this appliance can make it.
func (c config) trust() receipts.BundleTrust {
	return receipts.BundleTrust{
		Destination: c.destination, Manifest: c.manifest, Promotion: c.promotion, Receipt: c.lowReceipts,
	}
}

// apart refuses a state directory that is not itself one, and a state and an
// outbox of which one is, or lies in, the other: the program only reads the
// outbox.
func apart(outbox, stateDir string) error {
	info, err := os.Lstat(stateDir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("not a directory")
	}
	for _, pair := range []struct{ outer, inner string }{{outbox, stateDir}, {stateDir, outbox}} {
		within, err := contains(pair.outer, pair.inner)
		if err != nil {
			return err
		}
		if within {
			return errors.New("the state and the outbox are not apart")
		}
	}
	return nil
}

// contains reports whether the directory inner is outer or lies below it, by
// what the two names lead to.
func contains(outer, inner string) (bool, error) {
	want, err := os.Stat(outer)
	if err != nil {
		return false, err
	}
	at, err := filepath.EvalSymlinks(inner)
	if err != nil {
		return false, err
	}
	if at, err = filepath.Abs(at); err != nil {
		return false, err
	}
	for {
		info, err := os.Stat(at)
		if err != nil {
			return false, err
		}
		if os.SameFile(want, info) {
			return true, nil
		}
		parent := filepath.Dir(at)
		if parent == at {
			return false, nil
		}
		at = parent
	}
}
