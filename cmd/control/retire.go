package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// receiptsDir is the directory of the state that holds the ledger of
// internal/audit, which describes it.
const receiptsDir = "receipts"

// retireLine is the line of a retire: the number of entries it moved to the
// archive, the entries it kept, each with the code of the check that kept it,
// and the number of names it left alone (section 9.6). No file name is in it.
type retireLine struct {
	Retired int         `json:"retired"`
	Kept    []keptEntry `json:"kept"`
	Ignored int         `json:"ignored"`
}

type keptEntry struct {
	Position int       `json:"position"`
	Code     wire.Code `json:"code"`
}

// exitStatus is 3 if any entry was kept.
func (r retireLine) exitStatus() int {
	if len(r.Kept) > 0 {
		return exitRefused
	}
	return exitDone
}

// retire moves the batches that import has taken out of an inbox into an
// archive. It is offline: it reads no key that signs and opens no connection.
// It writes nothing under --state, records no receipt and judges none. Its
// checks of the whole run, in order, each of which changes nothing
// (docs/requests/T-005.md item 24, provisional):
//
//	CONFIG_INVALID      the appliance file
//	STATE_UNAVAILABLE   --state, --inbox or --archive is not an existing directory,
//	                    is a link, or has a ".." element in its path; or two of
//	                    them are the same directory, or one is below another
//	                    (the receipts of the state count as the state does); or
//	                    the inbox or the archive is not marked for its use
//	                    (audit.CheckMarkers)
//	STATE_INVALID       a record or a receipt in the state does not verify
//
// Then each entry of the inbox is retired or kept on its own (audit.Retire):
// one goes only where it is a batch of which the state holds every receipt.
// An error after some entries were retired leaves them retired. A second retire
// of the same archive while one runs is such an error, and retires nothing.
func retire(a retireArgs) (any, error) {
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	given := []*place{
		{path: a.state, what: "the state directory"},
		{path: a.inbox, what: "the inbox"},
		{path: a.archive, what: "the archive"},
	}
	for _, g := range given {
		// Tidying "link/.." away would name the directory beside the link, and
		// the system the one beside what the link leads to. Retire removes
		// files, so it does not choose between them.
		if slices.Contains(strings.Split(filepath.ToSlash(g.path), "/"), "..") {
			return nil, refuse(stateUnavailable, "the path of %s has a \"..\" element", g.what)
		}
		// The path that is looked at is the path that is opened: with a trailing
		// separator or a final "." element, the system follows a link that Lstat
		// would otherwise report as one.
		g.path = filepath.Clean(g.path)
		if err := plainDirectory(g.path, g.what); err != nil {
			return nil, err
		}
	}
	a.state, a.inbox, a.archive = given[0].path, given[1].path, given[2].path
	// The ledger has the layout of an inbox and holds every batch of its own:
	// as the inbox, all of it would be moved away. Its directory counts as the
	// state does, wherever a link may lead it. It need not be there yet.
	places := given
	ledgerDir := within(a.state, receiptsDir)
	if _, err := os.Stat(ledgerDir); err == nil {
		places = append(places, &place{path: ledgerDir, what: "the receipts of the state", of: given[0]})
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("retire: look at a directory: %w", err)
	}
	if err := apart(places); err != nil {
		return nil, err
	}
	// The directories are apart from the state that was given, which says
	// nothing of any other ledger: each must be marked for its use.
	if err := audit.CheckMarkers(a.inbox, a.archive); err != nil {
		return nil, unmarked(err)
	}
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	_, ledger, err := state.accounts(config)
	if err != nil {
		return nil, err
	}
	retired, kept, ignored, err := audit.Retire(a.inbox, a.archive, ledger.Holds)
	if err != nil {
		return nil, unmarked(err)
	}
	line := retireLine{Retired: retired, Kept: make([]keptEntry, 0, len(kept)), Ignored: ignored}
	for _, k := range kept {
		line.Kept = append(line.Kept, keptEntry{Position: k.Position, Code: k.Code})
	}
	return line, nil
}

// unmarked is the refusal of a directory that is not marked, and a fault for
// any other error.
func unmarked(err error) error {
	if errors.Is(err, audit.ErrNotMarked) {
		return refuse(stateUnavailable, "the inbox or the archive is not marked for its use by retire")
	}
	return fmt.Errorf("retire: %w", err)
}

// place is a directory that a retire is given, or one that counts as a part
// of one it is given.
type place struct {
	path, what string
	// of is the place that this one is a part of, and so lies in by design.
	of *place
	// above is the directory and then every directory it lies in, up to the
	// top, each after the links on the way to it were followed.
	above []fs.FileInfo
}

// apart refuses, with STATE_UNAVAILABLE, places of which two are the same
// directory or of which one lies anywhere below another. It judges the
// directories and not how their paths are written: every link on the way is
// followed, a relative path is taken from the working directory, and two
// directories are the same where the system says they are one file. A
// directory that cannot be found or looked at, or a parent of one, is a
// fault: where it cannot be told, nothing is moved.
func apart(places []*place) error {
	for _, p := range places {
		absolute, err := filepath.Abs(p.path)
		if err != nil {
			return fmt.Errorf("retire: find a directory: %w", err)
		}
		at, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			return fmt.Errorf("retire: find a directory: %w", err)
		}
		for {
			info, err := os.Stat(at)
			if err != nil {
				return fmt.Errorf("retire: look at a directory: %w", err)
			}
			p.above = append(p.above, info)
			parent := filepath.Dir(at)
			if parent == at {
				break
			}
			at = parent
		}
	}
	for _, p := range places {
		for _, other := range places {
			if p == other || p.of == other || other.of == p {
				continue
			}
			for depth, holder := range p.above {
				if !os.SameFile(holder, other.above[0]) {
					continue
				}
				if depth == 0 {
					return refuse(stateUnavailable, "%s is %s", p.what, other.what)
				}
				return refuse(stateUnavailable, "%s is in %s", p.what, other.what)
			}
		}
	}
	return nil
}
