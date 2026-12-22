package judge

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// This file looks for what a program may not write to standard output or
// standard error (docs/ACCEPTANCE.md section 2.3, provisional, D-39). A test
// registers each secret in Program.Secrets before the program can have seen it,
// and every run of that program, however it ends, fails if one of its streams
// holds the whole of one.
//
// Only the whole of a secret is looked for. How much of a key is enough to fail
// is open (D-39), and nothing here measures a part.

// The kinds of secret section 2.3 lists, as a failure names them.
const (
	KeyGiven       = "a private key the program was given"
	ContentGiven   = "a content SOURCE was given"
	ProvenanceMade = "a provenance text made at random"
	PackageMade    = "a package the test made"
)

const (
	// shortestSecret is the length in bytes below which a value is not looked
	// for: output that leaks nothing could hold it by chance.
	shortestSecret = 8
	// seedSize is the length of a signing key file, which holds a seed alone.
	seedSize = ed25519.SeedSize
	// searchEvery is how much of a stream is gathered before it is searched
	// while the program still runs, unless a secret is longer.
	searchEvery = 64 << 10
)

type secret struct {
	kind  string
	value []byte
}

// Secrets are what one test's programs may not write. Several programs and
// goroutines may use them at once.
type Secrets struct {
	mu       sync.Mutex
	known    map[[sha256.Size]byte]bool // by digest
	list     []secret
	longest  int
	included []*Secrets
}

// NewSecrets returns a set that holds nothing yet.
func NewSecrets() *Secrets { return &Secrets{known: map[[sha256.Size]byte]bool{}} }

// Add registers a value under its kind. A value so short that output could hold
// it by chance, an empty content for one, is passed over, as section 2.3 allows.
func (s *Secrets) Add(kind string, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	digest := sha256.Sum256(value)
	if len(value) < shortestSecret || s.known[digest] {
		return
	}
	s.known[digest] = true
	s.list = append(s.list, secret{kind, bytes.Clone(value)})
	s.longest = max(s.longest, len(value))
}

// Include has everything another set holds, now or later, count as in this one.
// The other may not include this one.
func (s *Secrets) Include(other *Secrets) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.included = append(s.included, other)
}

// AddKey registers the private key in a file a program is given: a seed, which
// is the whole file, or a PKCS#8 key in PEM, of which both the secret value and
// the file's own text are looked for. A file that holds neither is an error.
func (s *Secrets) AddKey(file []byte) error {
	// The line end after the text is no part of the secret.
	text := bytes.TrimSpace(file)
	if s.has(text) {
		return nil // a test gives the same file to run after run
	}
	block, _ := pem.Decode(file)
	if block == nil {
		if len(file) != seedSize {
			return fmt.Errorf("a key file of %d bytes is neither a seed nor a PEM file", len(file))
		}
		s.Add(KeyGiven, file)
		return nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return errors.New("the PEM file holds no PKCS#8 key")
	}
	switch key := parsed.(type) {
	case *ecdsa.PrivateKey:
		scalar, err := key.Bytes()
		if err != nil {
			return errors.New("the private scalar of the key cannot be read")
		}
		// A number is the same number without its leading zeros.
		s.Add(KeyGiven, bytes.TrimLeft(scalar, "\x00"))
	case ed25519.PrivateKey:
		s.Add(KeyGiven, key.Seed())
	default:
		return fmt.Errorf("the key is a %T, which the tests give no program", parsed)
	}
	s.Add(KeyGiven, text)
	return nil
}

func (s *Secrets) has(value []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.known[sha256.Sum256(value)]
}

// find returns the kind of a secret of which data holds the whole.
func (s *Secrets) find(data []byte) (kind string, found bool) {
	s.mu.Lock()
	list, included := s.list, s.included // only ever appended to
	s.mu.Unlock()
	for _, one := range list {
		if bytes.Contains(data, one.value) {
			return one.kind, true
		}
	}
	for _, other := range included {
		if kind, found := other.find(data); found {
			return kind, true
		}
	}
	return "", false
}

func (s *Secrets) longestValue() int {
	s.mu.Lock()
	longest, included := s.longest, s.included
	s.mu.Unlock()
	for _, other := range included {
		longest = max(longest, other.longestValue())
	}
	return longest
}

// reading is one way to read a stream: the bytes as they are, or what its
// digits spell when they are read from one of the places a value can start.
//
// White space inside a text form is passed over, so a value broken into lines
// is read whole, and so is a line end written \n, \r or \t as in a JSON string.
// Any other character that is no digit ends a group of digits, and the next
// group starts at a byte: "de:ad" and "0xde 0xad" are read as dead is.
type reading struct {
	form string
	// digits gives the value of each digit, -1 for what is none, and is nil for
	// the bytes as they are. bits is how many bits a digit carries.
	digits *[256]int8
	bits   int
	// ahead is how many zero bits are read before the first digit of a group.
	// Over the readings of a form it takes each value for which some digit
	// starts a byte, so a value is found wherever it starts in a longer text.
	ahead int

	pending uint // bits read and not yet a byte
	count   int  // how many
	escaped bool // the character before was a backslash
	out     []byte
}

func digitsOf(alphabets ...string) *[256]int8 {
	var table [256]int8
	for i := range table {
		table[i] = -1
	}
	for _, alphabet := range alphabets {
		for value, digit := range []byte(alphabet) {
			table[digit] = int8(value)
		}
	}
	return &table
}

const lettersAndDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// readings are the forms section 2.3 names. Hexadecimal is read in either case.
// Base64 is read in the standard and the URL alphabet, with padding or without.
func readings() []*reading {
	hexadecimal := digitsOf("0123456789abcdef", "0123456789ABCDEF")
	base64 := digitsOf(lettersAndDigits+"+/", lettersAndDigits+"-_")
	all := []*reading{{form: "as it is"}}
	for _, ahead := range []int{0, 4} {
		all = append(all, &reading{form: "in hexadecimal", digits: hexadecimal, bits: 4, ahead: ahead, count: ahead})
	}
	for _, ahead := range []int{0, 2, 4, 6} {
		all = append(all, &reading{form: "in base64", digits: base64, bits: 6, ahead: ahead, count: ahead})
	}
	return all
}

func (r *reading) read(p []byte) {
	if r.digits == nil {
		r.out = append(r.out, p...)
		return
	}
	for _, c := range p {
		if r.escaped {
			r.escaped = false
			if c == 'n' || c == 'r' || c == 't' {
				continue
			}
		}
		switch c {
		case '\\':
			r.escaped = true
			continue
		case ' ', '\t', '\r', '\n':
			continue
		}
		digit := r.digits[c]
		if digit < 0 {
			r.pending, r.count = 0, r.ahead
			continue
		}
		r.pending = r.pending<<r.bits | uint(digit)
		r.count += r.bits
		if r.count >= 8 {
			r.count -= 8
			r.out = append(r.out, byte(r.pending>>r.count)) //nolint:gosec // The eight bits above count.
			r.pending &= 1<<r.count - 1
		}
	}
}

// overheard is what a program has written to one stream, searched for secrets.
// Unlike what is kept for failure messages it misses nothing, however much is
// written: what is let go of has been searched.
type overheard struct {
	secrets *Secrets

	mu       sync.Mutex
	readings []*reading
	held     string // the kind and form of a secret found
}

func newOverheard(secrets *Secrets) *overheard {
	return &overheard{secrets: secrets, readings: readings()}
}

// hear takes what was written to the stream next.
func (o *overheard) hear(p []byte) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.held != "" {
		return
	}
	longest := o.secrets.longestValue()
	for _, r := range o.readings {
		r.read(p)
		if len(r.out) < 2*max(longest, searchEvery) {
			continue
		}
		o.search(r)
		// The start of a secret may be at the end. One registered later cannot
		// have started yet.
		r.out = append(r.out[:0], r.out[len(r.out)-longest:]...)
	}
}

func (o *overheard) search(r *reading) {
	if o.held != "" {
		return
	}
	if kind, found := o.secrets.find(r.out); found {
		o.held = kind + ", " + r.form
	}
}

// secretHeld returns the kind and form of a secret in what was written so far, or
// nothing.
func (o *overheard) secretHeld() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, r := range o.readings {
		o.search(r)
	}
	return o.held
}

// streams are the two streams of one run. The zero value hears nothing.
type streams struct{ stdout, stderr *overheard }

// listen has what takes the streams of a program that has not started pass on
// all of them, before it lets the judge see any. With no secrets it does
// nothing.
func (s *streams) listen(secrets *Secrets, stdout *boundedBuffer, stderr *raceWatch) {
	if secrets == nil {
		return
	}
	s.stdout, s.stderr = newOverheard(secrets), newOverheard(secrets)
	stdout.heard, stderr.heard = s.stdout, s.stderr
}

// leak returns an error if a stream holds a secret. It names the stream and the
// kind of secret and shows nothing of either stream.
func (s *streams) leak() error {
	var held []string
	for _, stream := range []struct {
		name  string
		heard *overheard
	}{{"standard output", s.stdout}, {"standard error", s.stderr}} {
		if stream.heard == nil {
			continue
		}
		if what := stream.heard.secretHeld(); what != "" {
			held = append(held, stream.name+" holds "+what)
		}
	}
	if len(held) == 0 {
		return nil
	}
	return errors.New(strings.Join(held, "; ") + " (docs/ACCEPTANCE.md section 2.3); neither stream is shown")
}
