package main

// The fake's state: one file for each transfer, and its package beside it.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
)

type entry struct {
	Route, Authorization string
	Attempts             int
	Failed, Submitted    bool
	// Unwritten says that the last attempt was killed before it was written.
	Unwritten      bool
	Source, Signer string
	Names, Keys    []string
	AtSend         uint64
	ProcessedAt    uint64
	Content        int
	Seed           []byte `json:",omitempty"`
}

const suffix = ".record"

func (p *program) path(name string) string { return filepath.Join(p.flags["--state"], name) }

// replace writes a file by a temporary one of its own and a rename.
func replace(path string, content []byte) error {
	tmp := path + "-" + hex.EncodeToString(random(8)) + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// save writes a transfer's record, and its package if one is given.
func (p *program) save(id string, e *entry, pkg []byte) error {
	if pkg != nil {
		if err := replace(p.path(id+".package"), pkg); err != nil {
			return err
		}
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return replace(p.path(id+suffix), data)
}

// load returns a transfer's record, nil if there is none.
func (p *program) load(id string) (*entry, error) {
	if _, err := os.Stat(p.path(id + suffix)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var e entry
	if err := kit.Load(p.path(id+suffix), &e); err != nil {
		return nil, err
	}
	return &e, nil
}

func (p *program) pkg(id string) ([]byte, error) { return os.ReadFile(p.path(id + ".package")) }

func (p *program) entries() (map[string]*entry, error) {
	list, err := os.ReadDir(p.flags["--state"])
	if err != nil {
		return nil, err
	}
	all := map[string]*entry{}
	for _, item := range list {
		id, ok := strings.CutSuffix(item.Name(), suffix)
		if !ok || strings.HasPrefix(id, ".") {
			continue
		}
		e, err := p.load(id)
		if err != nil {
			return nil, err
		}
		all[id] = e
	}
	return all, nil
}
