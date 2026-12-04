package queue

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
}

func TestKnownPoints(t *testing.T) {
	for _, p := range []Point{PointTaken, PointQueued, PointQuarantined, PointUploadAnswered, PointAckRecorded} {
		if !p.Known() {
			t.Errorf("%q is not known", p)
		}
	}
	for _, p := range []Point{"", "Taken", "taken ", "other", "ack_recorded"} {
		if p.Known() {
			t.Errorf("%q is known", p)
		}
	}
}

// Exactly five names are crash points.
func FuzzPointKnown(f *testing.F) {
	for _, p := range []string{"taken", "queued", "quarantined", "upload-answered", "ack-recorded", "", "Taken", "taken\x00"} {
		f.Add(p)
	}
	listed := map[string]bool{"taken": true, "queued": true, "quarantined": true, "upload-answered": true, "ack-recorded": true}
	f.Fuzz(func(t *testing.T, name string) {
		if got := Point(name).Known(); got != listed[name] {
			t.Fatalf("Known(%q) = %t", name, got)
		}
	})
}

func TestARefusalNamesItsCodeAndKeepsItsCause(t *testing.T) {
	cause := errors.New("synthetic cause")
	err := refuse("SOME_CODE", "the state: %w", cause)
	if got := err.Error(); got != "SOME_CODE: the state: synthetic cause" {
		t.Errorf("Error() = %q", got)
	}
	if !errors.Is(err, cause) {
		t.Error("the cause is not reachable")
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Code != "SOME_CODE" {
		t.Errorf("not a Refusal: %v", err)
	}
}

// Status of any path reads, takes no lock and changes nothing: it lists a
// directory in the shape the contract gives, or refuses with STATE_UNAVAILABLE
// when there is none.
func FuzzStatus(f *testing.F) {
	for _, path := range []string{"", ".", "state", "state/", "file", "link", "missing", "state/sub", "a\x00b"} {
		f.Add(path, uint8(0))
	}
	f.Add("state", uint8(1))
	f.Add("link", uint8(2))
	f.Fuzz(func(t *testing.T, name string, junk uint8) {
		root := t.TempDir()
		state := filepath.Join(root, "state")
		check(t, os.Mkdir(state, 0o700))
		check(t, os.Mkdir(filepath.Join(state, "sub"), 0o700))
		check(t, os.WriteFile(filepath.Join(root, "file"), nil, 0o600))
		check(t, os.Symlink(state, filepath.Join(root, "link")))
		for i := range junk % 3 {
			check(t, os.WriteFile(filepath.Join(state, "junk"+string('0'+rune(i))), []byte("not a record"), 0o600))
		}
		path := root
		if name != "" {
			path = root + "/" + strings.ReplaceAll(name, "..", "_")
		}
		before := tree(t, root)
		listing, err := Status(path)
		if tree(t, root) != before {
			t.Fatal("Status changed the tree")
		}
		if listing.Queued == nil || listing.Acknowledged == nil || listing.Held == nil || listing.Quarantined == nil {
			t.Fatalf("a list that is nil: %+v", listing)
		}
		if err != nil {
			var refusal *Refusal
			if errors.As(err, &refusal) && refusal.Code != CodeStateUnavailable {
				t.Fatalf("refused with %s", refusal.Code)
			}
			if len(listing.Queued)+len(listing.Acknowledged)+len(listing.Held)+len(listing.Quarantined) != 0 {
				t.Fatalf("a listing %+v with the error %v", listing, err)
			}
		}
	})
}

// tree names every entry under root, with the size of each file.
func tree(t testing.TB, root string) string {
	t.Helper()
	var all strings.Builder
	check(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		all.WriteString(path + " " + info.Mode().String() + " " + string('0'+rune(info.Size()%10)) + "\n")
		return nil
	}))
	return all.String()
}
