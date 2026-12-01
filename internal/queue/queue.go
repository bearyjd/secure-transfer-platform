// Package queue is a gateway's persistent queue (docs/ACCEPTANCE.md section 6):
// it takes packages from one CDS egress spool through the adapter in
// integration/cds, verifies them, records them durably and gives each queued
// package one upload attempt a run.
//
// The rules it holds:
//
//   - A package is queued only if its manifest verifies under a trusted
//     manifest-signing key, its transfer id is the one in its name, its signed
//     route is the gateway's own and no other bytes are recorded under that id.
//     All of that, and the configured limit, is checked again on the stored
//     bytes before every attempt.
//   - A state directory belongs to the route it was first used with.
//   - Nothing is uploaded before it is durably recorded as queued, and a queued
//     package leaves the queue only on an exact answer, which holds or
//     acknowledges it, or into quarantine. Nothing a gateway has taken is
//     deleted, except a second copy of bytes it holds already.
//   - A run that is killed anywhere is completed by the next one.
//
// An acknowledgement is what an authenticated receiver replied. It is not a
// receipt and nothing here says that anything was delivered: a gateway cannot
// verify a receipt.
//
// The state directory is the gateway's own. Whoever can write in it can change
// what the gateway records; the checks before each attempt limit what such a
// change can cause to be sent to a package that passes intake.
package queue

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// The codes a gateway reports beside those of the contract's verification order
// (docs/ACCEPTANCE.md section 6).
const (
	CodeSpoolUnavailable = "SPOOL_UNAVAILABLE"
	CodeStateUnavailable = "STATE_UNAVAILABLE"
	CodeBadName          = "BAD_NAME"
	CodeNotRegular       = "NOT_REGULAR"
	CodePackageEmpty     = "PACKAGE_EMPTY"
	CodePackageOverLimit = "PACKAGE_OVER_LIMIT"
	CodeIDMismatch       = "ID_MISMATCH"
	CodeWrongRoute       = "WRONG_ROUTE"
	CodeConflict         = "CONFLICT"
	CodeInconsistent     = "INCONSISTENT"
	// CodeQueueCorrupt reports a queued file that no longer holds the bytes
	// that were queued. The name is PROVISIONAL (docs/requests/T-070.md).
	CodeQueueCorrupt      = "QUEUE_CORRUPT"
	CodeServerUntrusted   = "SERVER_UNTRUSTED"
	CodeServerUnavailable = "SERVER_UNAVAILABLE"
	CodeNotAcknowledged   = "NOT_ACKNOWLEDGED"
)

// Point is a place in a run at which a test may have the program killed
// (docs/ACCEPTANCE.md section 6.5).
type Point string

// The crash points.
const (
	// PointTaken: an entry has left the spool for the state directory and is
	// not yet recorded as queued or quarantined.
	PointTaken Point = "taken"
	// PointQueued: a package is durably recorded as queued and no attempt to
	// upload it has begun.
	PointQueued Point = "queued"
	// PointQuarantined: a refused entry is durably recorded as quarantined.
	PointQuarantined Point = "quarantined"
	// PointUploadAnswered: an acknowledgement has been read and is not yet
	// recorded.
	PointUploadAnswered Point = "upload-answered"
	// PointAckRecorded: an acknowledgement is durably recorded.
	PointAckRecorded Point = "ack-recorded"
)

// Known reports whether p is a crash point.
func (p Point) Known() bool {
	switch p {
	case PointTaken, PointQueued, PointQuarantined, PointUploadAnswered, PointAckRecorded:
		return true
	}
	return false
}

// Sender reaches the one receiver of a gateway. *mtls.Client is the one a
// gateway uses: what a Sender does not do, such as following a redirect or
// sending a request twice, is what that type promises.
type Sender interface {
	// URL is the receiver's URL without a path.
	URL() string
	// Do sends one request once. The caller closes the answer's body.
	Do(*http.Request) (*http.Response, error)
}

// Config is what one run works with. Every field but Reach is required.
type Config struct {
	// Spool is the CDS egress spool of the gateway's route, and State the
	// gateway's own directory. Neither lies in the other.
	Spool, State string
	// Route is the gateway's route, from its appliance record. Nothing read
	// from a package, a name or an answer changes it.
	Route authorization.Route
	// Signers are the keys trusted for the purpose manifest-signing.
	Signers wire.KeySet
	// MaxPackageSize is the appliance's configured limit.
	MaxPackageSize uint64
	Sender         Sender
	// Reach is called each time the run reaches a crash point. Nil does
	// nothing.
	Reach func(Point)

	// before, which only this package's tests set, is told each operation that
	// changes the disk (durable.go).
	before func(operation string)
}

// Refusal says why a run did not start. Nothing was changed and no connection
// was opened.
type Refusal struct {
	Code  string
	cause error
}

// Error returns the code and what was wrong.
func (r *Refusal) Error() string { return r.Code + ": " + r.cause.Error() }

// Unwrap returns what was wrong.
func (r *Refusal) Unwrap() error { return r.cause }

func refuse(code, format string, a ...any) error {
	return &Refusal{Code: code, cause: fmt.Errorf(format, a...)}
}

// Package names a package by its transfer id and the SHA-256 of its whole file.
type Package struct {
	TransferID string `json:"transfer_id"`
	Digest     string `json:"package_digest"`
}

// Duplicate is the name of an entry whose bytes the gateway held already.
type Duplicate struct {
	Name string `json:"name"`
}

// Quarantined is an entry kept aside, never to be uploaded, and why. A name
// that is not UTF-8 is written with replacement characters.
type Quarantined struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// Acknowledged is a package and the result its receiver answered. It does not
// say that anything was delivered.
type Acknowledged struct {
	Package
	Result string `json:"result"`
}

// Coded is a package that is held or pending, and why.
type Coded struct {
	Package
	Code string `json:"code"`
}

// Report is what one run did. Every list is present, and sorted by its first
// member.
type Report struct {
	Received     []Package      `json:"received"`
	Duplicates   []Duplicate    `json:"duplicates"`
	Quarantined  []Quarantined  `json:"quarantined"`
	Acknowledged []Acknowledged `json:"acknowledged"`
	Held         []Coded        `json:"held"`
	Pending      []Coded        `json:"pending"`
}

func newReport() Report {
	return Report{
		Received: []Package{}, Duplicates: []Duplicate{}, Quarantined: []Quarantined{},
		Acknowledged: []Acknowledged{}, Held: []Coded{}, Pending: []Coded{},
	}
}

func byID(a, b Package) int { return cmp.Compare(a.TransferID, b.TransferID) }

func byName(a, b Quarantined) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Code, b.Code))
}

func (r *Report) sort() {
	slices.SortFunc(r.Received, byID)
	slices.SortFunc(r.Duplicates, func(a, b Duplicate) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(r.Quarantined, byName)
	slices.SortFunc(r.Acknowledged, func(a, b Acknowledged) int { return byID(a.Package, b.Package) })
	slices.SortFunc(r.Held, func(a, b Coded) int { return byID(a.Package, b.Package) })
	slices.SortFunc(r.Pending, func(a, b Coded) int { return byID(a.Package, b.Package) })
}

func (c Config) complete() error {
	switch {
	case c.Route != authorization.High && c.Route != authorization.Low:
		return errors.New("no route")
	case c.MaxPackageSize < 1 || c.MaxPackageSize > wire.ParserCeiling:
		return errors.New("no size limit from 1 to the parser ceiling")
	case c.Sender == nil:
		return errors.New("no sender")
	}
	return nil
}

// Run takes in every entry of the spool, completing first what an earlier run
// left unrecorded, and then gives each queued package one attempt.
//
// A *Refusal means that nothing was done. Any other error is a fault: the
// report holds what was done all the same, and the state directory records it.
// A fault in taking entries in does not keep the packages already queued from
// their attempt.
func Run(ctx context.Context, c Config) (report Report, err error) {
	if err := c.complete(); err != nil {
		return newReport(), fmt.Errorf("queue: %w", err)
	}
	if err := checkDirectories(c.Spool, c.State); err != nil {
		return newReport(), err
	}
	s, err := openStore(c.State, c.Route, c.before)
	if err != nil {
		return newReport(), err
	}
	r := &run{config: c, store: s, report: newReport()}
	defer func() { err = errors.Join(err, s.close()) }()
	intake := r.intake()
	upload := r.upload(ctx)
	r.report.sort()
	return r.report, errors.Join(intake, upload)
}

// run is one call of Run at work.
type run struct {
	config Config
	store  *store
	report Report
}

func (r *run) reach(p Point) {
	if r.config.Reach != nil {
		r.config.Reach(p)
	}
}
