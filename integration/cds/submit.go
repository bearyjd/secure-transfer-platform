package cds

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Submission asks for one package to be put into one flow of the device.
type Submission struct {
	// Spool is the ingress spool, which holds route-high/ and route-low/.
	Spool string
	// Route chooses the flow. The package is never put anywhere else.
	Route Route
	// TransferID is the lowercase text form of the transfer's UUIDv7.
	TransferID string
	// Package is the file holding the package. It has to be a regular file
	// itself, not a link to one. It is read and left as it is.
	Package string
	// Size is the length the caller says the package has.
	Size uint64
	// MaxPackageSize is the configured limit, from 1 to MaxPackageSizeCeiling.
	// Zero is no limit configured, which is refused.
	MaxPackageSize uint64
	// AllowSent lets the package be submitted although the flow's sent/
	// directory holds <id>.pkg: a retry of a transfer the device has taken.
	// The zero value refuses it (ALREADY_SUBMITTED).
	AllowSent bool
	// AllowRejected does the same, separately, for the flow's rejected/
	// directory (ALREADY_REJECTED). Neither field covers the other directory.
	AllowRejected bool
}

// Submitted is a package that has its name in a flow directory, complete. It is
// pending: the device has not been seen to take it.
type Submitted struct {
	TransferID string
	// Flow is the flow directory's name.
	Flow string
	// Size is the number of bytes written.
	Size uint64
}

// ErrNotSynced says that the package has its name in the flow directory, where
// the device may take it, but that the directory could not be synced, so the
// name may not survive a loss of power. It is not a refusal: ask TransferStatus
// before doing anything with the transfer again.
var ErrNotSynced = errors.New("the package is in the flow directory, which could not be synced")

// packageMode lets the group of a submitted file, the device's, read it.
const packageMode fs.FileMode = 0o640

// Submit writes the package under a temporary name in the route's flow
// directory, syncs it, renames it to <transfer id>.pkg and syncs the directory.
// The name holds the complete package or nothing.
//
// The checks run in the order of docs/ACCEPTANCE.md section 4.2, and the first
// that fails is returned as a *Refusal. A refused submission leaves the spool
// as it was. Between ALREADY_PENDING and the checks of the package file, a
// transfer already in the flow's rejected/ or sent/ directory is refused, unless
// AllowRejected or AllowSent says otherwise for that directory (provisional,
// docs/requests/T-030.md). An allowed entry is left as it is. Any other error is
// a fault: the package has not been submitted, unless the error is
// ErrNotSynced.
func Submit(s Submission) (Submitted, error) {
	if !validLimit(s.MaxPackageSize) {
		return Submitted{}, refuse(CodeConfigInvalid, "the size limit is not from 1 to %d", MaxPackageSizeCeiling)
	}
	if _, err := ParseRoute(string(s.Route)); err != nil {
		return Submitted{}, err
	}
	id, err := ParseTransferID(s.TransferID)
	if err != nil {
		return Submitted{}, err
	}
	flow, flowName, err := openSubmissionFlow(s.Spool, s.Route)
	if err != nil {
		return Submitted{}, err
	}
	// Closing releases the lock and changes nothing, so that its error could
	// only hide what happened to the package.
	defer func() { _ = flow.close() }()
	// Two submissions of one transfer must not both find its name free.
	if err := flow.lock(); err != nil {
		return Submitted{}, fmt.Errorf("submit %s: %w", id, err)
	}
	name := id + packageSuffix
	if err := vacant(flow, name, s); err != nil {
		return Submitted{}, wrapFault("submit "+id, err)
	}

	pkg, err := openPackage(s)
	if err != nil {
		return Submitted{}, wrapFault("submit "+id, err)
	}
	defer func() { _ = pkg.Close() }() // read only

	n, err := flow.writeTemporary(name, pkg, s.MaxPackageSize, packageMode)
	if err != nil {
		return Submitted{}, fmt.Errorf("submit %s: %w", id, err)
	}
	if err := publish(flow, s, name, n); err != nil {
		if removeErr := flow.remove(temporaryName(name)); removeErr != nil {
			// A temporary file is left, so the spool is not as it was and
			// this is no refusal.
			return Submitted{}, fmt.Errorf("submit %s: %s; and its temporary file stays: %w", id, err.Error(), removeErr)
		}
		return Submitted{}, wrapFault("submit "+id, err)
	}
	if err := flow.sync(); err != nil {
		return Submitted{}, fmt.Errorf("submit %s: %w: %w", id, ErrNotSynced, err)
	}
	return Submitted{TransferID: id, Flow: flowName, Size: n}, nil
}

// publish gives the temporary file of n bytes its name, if everything that
// allowed the submission still holds.
func publish(flow *directory, s Submission, name string, n uint64) error {
	// The bytes read decide, whatever the file system said before.
	if err := checkLength(n, s.Size, s.MaxPackageSize); err != nil {
		return err
	}
	// The directory opened must still be the route's, and the name still free.
	now, _, err := openSubmissionFlow(s.Spool, s.Route)
	if err != nil {
		return err
	}
	same := os.SameFile(flow.info, now.info)
	if err := now.close(); err != nil {
		return err
	}
	if !same {
		return refuse(CodeFlowUnavailable, "the flow directory was replaced")
	}
	if err := vacant(flow, name, s); err != nil {
		return err
	}
	if err := flow.root.Rename(temporaryName(name), name); err != nil {
		return fmt.Errorf("rename the package into place: %w", err)
	}
	return nil
}

// wrapFault adds context to an error that is not a refusal.
func wrapFault(context string, err error) error {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal
	}
	return fmt.Errorf("%s: %w", context, err)
}

// CheckSubmissionFlow makes the checks Submit makes on the route and its flow
// directory, so that a caller can refuse before it records or spends anything:
// the route is HIGH or LOW (BAD_ROUTE), and its flow directory is itself a
// directory that is seen to be apart from the other route's (FLOW_UNAVAILABLE,
// see apart). It changes nothing. A nil answer promises nothing about a later
// call: Submit checks again.
func CheckSubmissionFlow(spool string, route Route) error {
	if _, err := ParseRoute(string(route)); err != nil {
		return err
	}
	flow, _, err := openSubmissionFlow(spool, route)
	if err != nil {
		return err
	}
	if err := flow.close(); err != nil {
		return fmt.Errorf("check the flow of route %s: %w", route, err)
	}
	return nil
}

// openFlow opens the route's flow directory in the ingress spool. The directory
// must be there and be a directory itself: a link is not, whatever it points
// to. Every failure is FLOW_UNAVAILABLE, and nothing else is tried in its
// place.
func openFlow(spool string, route Route) (*directory, string, error) {
	name, ok := route.flow()
	if !ok {
		return nil, "", refuse(CodeBadRoute, "not a route")
	}
	unavailable := func(why error) (*directory, string, error) {
		return nil, "", refuse(CodeFlowUnavailable, "%s: %v", name, why)
	}
	parent, err := openDirectory(spool)
	if err != nil {
		return unavailable(err)
	}
	seen, err := parent.root.Lstat(name)
	if err := errors.Join(err, parent.close()); err != nil {
		return unavailable(err)
	}
	if !seen.IsDir() {
		return unavailable(errors.New("not a directory"))
	}
	flow, err := openDirectory(spool + "/" + name)
	if err != nil {
		return unavailable(err)
	}
	// Opening follows a link. What was opened has to be the directory that was
	// seen to be one, not what a link put there since leads to.
	if !os.SameFile(seen, flow.info) {
		return unavailable(errors.Join(errChanged, flow.close()))
	}
	return flow, name, nil
}

// openSubmissionFlow opens the flow directory a package may be put into: the one
// openFlow opens, if the routes are seen to be apart (apart). If they are not,
// that too is FLOW_UNAVAILABLE.
func openSubmissionFlow(spool string, route Route) (*directory, string, error) {
	flow, name, err := openFlow(spool, route)
	if err != nil {
		return nil, "", err
	}
	if err := apart(spool, route, flow.info); err != nil {
		return nil, "", refuse(CodeFlowUnavailable, "%s: %v", name, errors.Join(err, flow.close()))
	}
	return flow, name, nil
}

// apart returns nil only if no name of the other route in the spool is seen to
// lead to a directory of the route asked for, by a link or a mount. A route's
// names are its flow directory and that directory's sent/ and rejected/. The
// device takes what lies in a flow directory by that flow, and moves what it
// took, or would not take, into sent/ or rejected/: one directory under names of
// both routes would let a package leave by the route that was not asked for, or
// show it under the other.
//
// It looks from both sides, so that a LOW submission is refused whichever route
// holds the link. For a HIGH one a single case is left to Submit's look into
// sent/ and rejected/, which cannot leave the flow: the HIGH flow's own sent/ or
// rejected/ being a link to one of the LOW flow that lies outside the HIGH flow.
// That is a fault there and nothing is submitted, but CheckSubmissionFlow does
// not report it. Where the LOW names lie inside the HIGH flow directory, the
// HIGH flow's own sent/ and rejected/ can lead to them without leaving it, and
// that is refused here.
//
// Only what the six names hold or lead to is looked at. Nothing of the other
// flow is opened, listed or changed. A name that holds nothing shares nothing. A
// link under any of them that cannot be followed is refused, wherever it points:
// the device makes directories when it starts, which can give such a link one to
// lead to. This is the caller's view of the file system, not the device's.
func apart(spool string, route Route, flow fs.FileInfo) error {
	name, _ := route.flow()
	otherName, _ := route.other().flow()

	own := []place{{name: name, info: flow}}
	for _, sub := range []string{sentDir, rejectedDir} {
		p, err := placeAt(spool, name+"/"+sub)
		if err != nil {
			return err
		}
		own = append(own, p)
	}
	for _, path := range []string{otherName, otherName + "/" + sentDir, otherName + "/" + rejectedDir} {
		other, err := placeAt(spool, path)
		if err != nil {
			return err
		}
		if other.info == nil {
			continue
		}
		for _, mine := range own {
			if mine.info == nil || !os.SameFile(other.info, mine.info) {
				continue
			}
			// The one case left to Submit (see above): a link of the HIGH flow
			// that leaves the flow, which Submit cannot follow. One that stays
			// inside it is not left: its names and the LOW names are then the
			// same directories, and Submit would follow it.
			if route == RouteHigh && mine.linked && !other.linked && path != otherName {
				inside, err := leadsInto(spool, path, name)
				if err != nil {
					return err
				}
				if !inside {
					continue
				}
			}
			return fmt.Errorf("%s leads to the same directory as %s", path, mine.name)
		}
	}
	return nil
}

// leadsInto reports whether the directory the name leads to, every link followed,
// is the directory the other name leads to or lies in it. Both are given from
// the spool.
func leadsInto(spool, name, in string) (bool, error) {
	child, err := filepath.EvalSymlinks(spool + "/" + name)
	if err != nil {
		return false, fmt.Errorf("follow %q: %w", name, err)
	}
	parent, err := filepath.EvalSymlinks(spool + "/" + in)
	if err != nil {
		return false, fmt.Errorf("follow %q: %w", in, err)
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false, fmt.Errorf("compare %q and %q: %w", name, in, err)
	}
	return rel != ".." && !strings.HasPrefix(rel, "../"), nil
}

// place is what one name of the spool holds.
type place struct {
	name string
	// info is what the name holds or leads to, nil if nothing.
	info fs.FileInfo
	// linked says that the name itself is a symbolic link.
	linked bool
}

// placeAt looks at a name of the spool, and fails as target does.
func placeAt(spool, name string) (place, error) {
	path := spool + "/" + name
	info, err := target(path)
	if err != nil || info == nil {
		return place{name: name}, err
	}
	entry, err := os.Lstat(path)
	if err != nil {
		return place{name: name}, fmt.Errorf("look at %q: %w", path, err)
	}
	return place{name: name, info: info, linked: entry.Mode()&fs.ModeSymlink != 0}, nil
}

// target returns what the name at path holds, a link followed to its end, or nil
// if it holds nothing: there is no such entry, or what the path goes through is
// not a directory. A link that cannot be followed, whatever stops it, is an
// error and never nothing.
func target(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look at %q: %w", path, err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return info, nil
	}
	if info, err = os.Stat(path); err != nil {
		return nil, fmt.Errorf("follow the link at %q: %w", path, err)
	}
	return info, nil
}

// vacant refuses a transfer whose name the flow already knows. A pending one is
// always refused; one in rejected/ or sent/ unless the submission allows that
// directory. All three are looked at whatever is allowed, so that a look that
// fails stays a fault. The flow directory is looked at first: the device moves a
// package from there to rejected/ or sent/, so one that moves meanwhile is still
// found.
func vacant(flow *directory, name string, s Submission) error {
	for _, place := range []struct {
		path    string
		code    Code
		allowed bool
	}{
		{name, CodeAlreadyPending, false},
		{filepath.Join(rejectedDir, name), CodeAlreadyRejected, s.AllowRejected},
		{filepath.Join(sentDir, name), CodeAlreadySubmitted, s.AllowSent},
	} {
		info, err := flow.lookup(place.path)
		if err != nil {
			return err
		}
		if info != nil && !place.allowed {
			return refuse(place.code, "%s exists", place.path)
		}
	}
	return nil
}

// openPackage runs the checks on the package file as it stands and opens it.
func openPackage(s Submission) (*os.File, error) {
	seen, err := os.Lstat(s.Package)
	if err != nil {
		return nil, fmt.Errorf("the package file: %w", err)
	}
	if !seen.Mode().IsRegular() {
		return nil, refuse(CodeNotRegular, "the package is not a regular file")
	}
	if err := checkLength(uint64(seen.Size()), s.Size, s.MaxPackageSize); err != nil { //nolint:gosec // A file's length is not negative.
		return nil, err
	}
	// The path is the caller's own. A link or a named pipe put there since the
	// look above is neither followed nor waited for.
	f, err := os.OpenFile(s.Package, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("the package file: %w", err)
	}
	if err := sameFileStill(f, seen); err != nil {
		return nil, errors.Join(fmt.Errorf("the package file: %w", err), f.Close())
	}
	return f, nil
}

// checkLength judges the length of a package: not empty, within the limit, and
// the length the caller gave.
func checkLength(n, declared, limit uint64) error {
	switch {
	case n == 0:
		return refuse(CodePackageEmpty, "the package is empty")
	case n > limit:
		return refuse(CodePackageOverLimit, "the package is over the limit of %d bytes", limit)
	case n != declared:
		return refuse(CodeSizeMismatch, "the package has %d bytes, not %d", n, declared)
	}
	return nil
}
