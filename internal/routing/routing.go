// Package routing keeps a transfer on its route: which flow directory of the
// CDS ingress spool a route names, what that directory shows about a transfer,
// and which recipient keys a package of a route is encrypted to.
//
// There are two routes, no other, and none is a default. Nothing here turns one
// route into the other: what a route cannot have is refused. A HIGH transfer has
// the HIGH flow directory and HIGH recipients, or nothing.
//
// A flow directory is only looked at here. Writing into one is the CDS
// adapter's (integration/cds). Nothing read from a spool says that anything was
// delivered: a file that reached sent/ was submitted to the device and nothing
// more.
package routing

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// The reasons a route cannot be served (docs/ACCEPTANCE.md section 10, which is
// provisional).
const (
	FlowUnavailable wire.Code = "FLOW_UNAVAILABLE"
	NoRecipient     wire.Code = "NO_RECIPIENT"
)

// The flow directories of the ingress spool (docs/CDS-INTEGRATION.md).
const (
	flowHigh = "route-high"
	flowLow  = "route-low"

	// The directories of a flow the device moves a package to.
	sentDir     = "sent"
	rejectedDir = "rejected"

	// packageSuffix ends the name of every package in a spool.
	packageSuffix = ".pkg"
)

var (
	// errRoute says that a value is neither of the two routes.
	errRoute = errors.New("not a route")
	// errChanged says that a flow directory's name led elsewhere by the time it
	// was opened.
	errChanged = errors.New("changed while it was opened")
)

// Routes are the two routes, HIGH first.
func Routes() []authorization.Route {
	return []authorization.Route{authorization.High, authorization.Low}
}

// Flow returns the name of the route's flow directory. A value that is not
// exactly HIGH or LOW is an error: it has no flow.
func Flow(route authorization.Route) (string, error) {
	switch route {
	case authorization.High:
		return flowHigh, nil
	case authorization.Low:
		return flowLow, nil
	default:
		return "", errRoute
	}
}

// Directories returns the names of the ingress spool and of what in it holds
// packages by flow: each route's flow directory and that directory's sent/ and
// rejected/. The spool is first. It only joins names, with nothing cleaned away,
// so that the system resolves each as it would resolve the spool's own.
func Directories(spool string) []string {
	high, low := spool+"/"+flowHigh, spool+"/"+flowLow
	return []string{
		spool,
		high, high + "/" + sentDir, high + "/" + rejectedDir,
		low, low + "/" + sentDir, low + "/" + rejectedDir,
	}
}

// Sight is what a route's flow directory shows about one transfer. Each field
// speaks of the entry <transfer id>.pkg.
type Sight struct {
	// Pending says that the flow directory holds the entry, of any type.
	Pending bool
	// Rejected says that its rejected/ holds the entry, of any type.
	Rejected bool
	// Sent says that its sent/ holds the entry, of any type.
	Sent bool
	// SentFile says that the entry in sent/ is a regular file. It then reached
	// the device's side and nothing more is known.
	SentFile bool
}

// Shows reports whether the flow directory shows the transfer anywhere.
func (s Sight) Shows() bool { return s.Pending || s.Rejected || s.Sent }

// FlowDir is a route's flow directory, held open: what is looked at through it
// is looked at in that directory, whatever its name leads to meanwhile.
type FlowDir struct {
	root *os.Root
}

// OpenFlow opens the route's flow directory in the ingress spool, which may
// itself be reached through a symbolic link. The flow directory must be there
// and be a directory itself: a link is not, whatever it points to. It creates
// nothing and never opens the other route's directory in its place.
//
// A flow directory that is not there or is no directory is refused with
// FLOW_UNAVAILABLE. An error without a code says that it could not be told
// which: a fault.
func OpenFlow(spool string, route authorization.Route) (*FlowDir, error) {
	name, err := Flow(route)
	if err != nil {
		return nil, fmt.Errorf("open flow: %w", err)
	}
	if spool == "" {
		return nil, errors.New("open flow: no spool")
	}
	path := spool + "/" + name
	seen, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, wire.Refusef(FlowUnavailable, "%s is not there", name)
	}
	if err != nil {
		return nil, fmt.Errorf("open flow %s: %w", name, err)
	}
	if !seen.IsDir() {
		return nil, wire.Refusef(FlowUnavailable, "%s is not a directory", name)
	}
	// "/." makes the system refuse whatever is not a directory before it opens
	// it.
	root, err := os.OpenRoot(path + "/.")
	if err != nil {
		return nil, fmt.Errorf("open flow %s: %w", name, err)
	}
	// Opening follows a link. What was opened has to be the directory that was
	// seen to be one, not what a link put there since leads to.
	opened, err := root.Stat(".")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open flow %s: %w", name, err), root.Close())
	}
	if !os.SameFile(seen, opened) {
		return nil, errors.Join(wire.Refusef(FlowUnavailable, "%s %w", name, errChanged), root.Close())
	}
	return &FlowDir{root: root}, nil
}

// Close releases the directory.
func (f *FlowDir) Close() error { return f.root.Close() }

// Look reports what the flow directory shows about the transfer. The flow
// directory is looked at first and sent/ last: the device moves a package from
// the first to rejected/ or sent/, so one that moves meanwhile is still seen.
//
// Whatever stops a look, other than there being no such entry, is an error: the
// answer is then not known.
func (f *FlowDir) Look(id authorization.TransferID) (Sight, error) {
	name := id.String() + packageSuffix
	var s Sight
	pending, err := f.lookup(name)
	if err != nil {
		return Sight{}, err
	}
	rejected, err := f.lookup(rejectedDir + "/" + name)
	if err != nil {
		return Sight{}, err
	}
	sent, err := f.lookup(sentDir + "/" + name)
	if err != nil {
		return Sight{}, err
	}
	s.Pending, s.Rejected, s.Sent = pending != nil, rejected != nil, sent != nil
	s.SentFile = sent != nil && sent.Mode().IsRegular()
	return s, nil
}

// IsRejected looks only for the transfer's entry in rejected/.
func (f *FlowDir) IsRejected(id authorization.TransferID) (bool, error) {
	info, err := f.lookup(rejectedDir + "/" + id.String() + packageSuffix)
	return info != nil, err
}

// lookup returns what the name holds, a link not followed, or nil if it holds
// nothing: there is no such entry, or what the name goes through is not a
// directory.
func (f *FlowDir) lookup(name string) (fs.FileInfo, error) {
	info, err := f.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look at %q in a flow directory: %w", name, err)
	}
	return info, nil
}

// Look opens the route's flow directory and reports what it shows about the
// transfer, as FlowDir.Look does. Where the flow directory is not there or is
// not itself a directory it shows nothing, and ok is false; that is no error.
// One that changes while it is opened is an error: what it shows is not known.
func Look(spool string, route authorization.Route, id authorization.TransferID) (s Sight, ok bool, err error) {
	flow, err := OpenFlow(spool, route)
	code, refused := wire.CodeOf(err)
	if refused && code == FlowUnavailable && !errors.Is(err, errChanged) {
		return Sight{}, false, nil
	}
	if err != nil {
		// As text only: this is a fault, and not a refusal for its caller.
		return Sight{}, false, fmt.Errorf("look at the flow of route %s: %s", route, err.Error())
	}
	s, err = flow.Look(id)
	if err := errors.Join(err, flow.Close()); err != nil {
		return Sight{}, false, err
	}
	return s, true, nil
}
