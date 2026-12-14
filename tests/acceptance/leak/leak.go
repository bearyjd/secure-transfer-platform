// Package leak looks for what a program may not leave in clear: a content it was
// given, and a provenance text (docs/ACCEPTANCE.md sections 10.7 and 10.10).
//
// A test registers each secret before the program can have seen it, and a
// secret is random where it is sampled. So a file that once held nothing
// registered cannot come to hold a later secret without changing, and Check
// reads such a file again without searching it. Of a secret the scanner keeps samples of Sample bytes: one every Every bytes from the
// start, and the last. A file that holds a secret as it was given holds every
// one of them, and a file that holds a long enough part of it holds one. A
// secret in another form, compressed, encoded or cut finer than that, is not
// found.
package leak

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	// Sample is the length of what is looked for. A secret must be at least as
	// long and, as the tests make them, random there, so that no match is by
	// chance.
	Sample = 16
	// Every is how far apart the samples of a secret start.
	Every = 4096
)

type sample struct {
	value []byte
	what  string
}

// Scanner holds the samples of the secrets registered. It may be used by
// several goroutines at once.
type Scanner struct {
	mu      sync.Mutex
	samples map[uint64][]sample // by the sample's first eight bytes
	// starts marks the first two bytes of every sample, which rules out most
	// places of a file without a look into the map.
	starts [1 << 16]bool
	// clean holds the digests of the contents Check has searched and found
	// nothing in.
	clean map[[sha256.Size]byte]bool
}

// New returns a scanner that looks for nothing yet.
func New() *Scanner {
	return &Scanner{samples: map[uint64][]sample{}, clean: map[[sha256.Size]byte]bool{}}
}

// Add registers a secret under a name for failure messages.
func (s *Scanner) Add(what string, secret []byte) error {
	if len(secret) < Sample {
		return fmt.Errorf("leak: %s is %d bytes, too short to look for", what, len(secret))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	add := func(at int) {
		value := bytes.Clone(secret[at : at+Sample])
		key := binary.LittleEndian.Uint64(value)
		s.samples[key] = append(s.samples[key], sample{value, what})
		s.starts[binary.LittleEndian.Uint16(value)] = true
	}
	last := len(secret) - Sample
	for at := 0; at < last; at += Every {
		add(at)
	}
	add(last)
	return nil
}

// Find returns the name of a secret of which data holds a sample.
func (s *Scanner) Find(data []byte) (what string, found bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for at := 0; at+Sample <= len(data); at++ {
		if !s.starts[binary.LittleEndian.Uint16(data[at:])] {
			continue
		}
		for _, candidate := range s.samples[binary.LittleEndian.Uint64(data[at:])] {
			if bytes.Equal(data[at:at+Sample], candidate.value) {
				return candidate.what, true
			}
		}
	}
	return "", false
}

// Check reads every regular file under the roots, following no link, and the
// text of every link and every name, and returns an error naming the first that
// holds a sample. A root that does not exist holds nothing. An entry that is
// gone by the time it is read, as when a device moves it, is passed over.
func (s *Scanner) Check(roots ...string) error {
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if path != root {
				if what, found := s.Find([]byte(d.Name())); found {
					return fmt.Errorf("the name of %s holds %s in clear", path, what)
				}
			}
			var data []byte
			switch {
			case d.Type().IsRegular():
				data, err = read(path)
			case d.Type()&fs.ModeSymlink != 0:
				var target string
				target, err = os.Readlink(path)
				data = []byte(target)
			default:
				return nil
			}
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if what, found := s.search(data); found {
				return fmt.Errorf("%s holds %s in clear", path, what)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("leak: %w", err)
		}
	}
	return nil
}

// search is Find for the content of a file, remembering what held nothing.
func (s *Scanner) search(data []byte) (what string, found bool) {
	sum := sha256.Sum256(data)
	s.mu.Lock()
	known := s.clean[sum]
	s.mu.Unlock()
	if known {
		return "", false
	}
	what, found = s.Find(data)
	if !found {
		s.mu.Lock()
		s.clean[sum] = true
		s.mu.Unlock()
	}
	return what, found
}

// read reads a regular file without following a link or waiting on a pipe that
// has taken its place.
func read(path string) (data []byte, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // The tests read the files a program made.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, err
	}
	return io.ReadAll(f)
}
