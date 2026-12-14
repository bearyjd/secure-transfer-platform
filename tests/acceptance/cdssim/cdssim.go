// Package cdssim builds and runs the real clapet-sim, the cross-domain device
// the tests of the CDS adapter run against (docs/ACCEPTANCE.md section 4.5). It
// waits for the simulator's audit records; it never reads the clock to decide
// that something happened.
//
// clapet's audit record named "delivered" says that clapet released a file into
// an egress spool. It is not delivery in this platform's sense, which only a
// valid signed receipt shows.
package cdssim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// Flow names of clapet/policy/example.toml.
const (
	RouteHigh = "route-high"
	RouteLow  = "route-low"
)

const (
	examplePolicy = "clapet/policy/example.toml"
	startDeadline = 60 * time.Second
	stderrKept    = 16 << 10
)

// components are the processes that say "ready" before the device works.
var components = []string{"ingress:source", "guard", "egress:high", "egress:low"}

// Limits are the limits a test policy gives a flow. A zero leaves the example
// policy's value.
type Limits struct {
	// MaxSize is the largest transfer in bytes.
	MaxSize uint64
	// Rate is the number of cells a second.
	Rate uint64
}

// Policy names the flows whose limits differ from the example policy. A nil
// Policy is the example policy itself.
type Policy map[string]Limits

func (p Policy) String() string {
	var parts []string
	for _, flow := range slices.Sorted(maps.Keys(p)) {
		parts = append(parts, fmt.Sprintf("%s max_size=%d rate=%d", flow, p[flow].MaxSize, p[flow].Rate))
	}
	if len(parts) == 0 {
		return "the example policy"
	}
	return strings.Join(parts, "; ")
}

var (
	flowName = regexp.MustCompile(`^name\s*=\s*"([^"]*)"`)
	setting  = regexp.MustCompile(`^(max_size|rate)(\s*=\s*)([0-9_]+)`)
)

// Rewrite returns the example policy's text with the limits changed. The
// interfaces and the flows stay as they are. It fails if a flow the policy
// names, or a limit it changes, is not there.
func Rewrite(example []byte, p Policy) ([]byte, error) {
	var out bytes.Buffer
	flow := ""
	done := map[string]bool{}
	for line := range strings.SplitAfterSeq(string(example), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			flow = ""
		}
		if m := flowName.FindStringSubmatch(trimmed); m != nil {
			flow = m[1]
		}
		if m := setting.FindStringSubmatch(trimmed); m != nil && flow != "" {
			value := p[flow].Rate
			if m[1] == "max_size" {
				value = p[flow].MaxSize
			}
			if value != 0 {
				done[flow+" "+m[1]] = true
				line = m[1] + m[2] + strconv.FormatUint(value, 10) + "\n"
			}
		}
		out.WriteString(line)
	}
	for flow, limits := range p {
		for name, value := range map[string]uint64{"max_size": limits.MaxSize, "rate": limits.Rate} {
			if value != 0 && !done[flow+" "+name] {
				return nil, fmt.Errorf("test policy: no %s of a flow %q to change", name, flow)
			}
		}
	}
	return out.Bytes(), nil
}

type built struct {
	once sync.Once
	path string
	err  error
}

var (
	builds   sync.Map // policy text to *built
	buildDir = sync.OnceValues(func() (string, error) { return os.MkdirTemp("", "acceptance-clapet-") })
)

// Build returns clapet-sim built with the policy, with
// make -C <root>/clapet BUILD=<new directory>, adding POLICY=<file> for a test
// policy. A test process builds each policy once.
func Build(t testing.TB, p Policy) string {
	t.Helper()
	root, err := judge.ModuleRoot()
	if err != nil {
		t.Fatalf("build clapet-sim: %v", err)
	}
	var text []byte
	if len(p) > 0 {
		example, err := os.ReadFile(filepath.Join(root, examplePolicy)) //nolint:gosec // The repository's own policy.
		if err != nil {
			t.Fatalf("build clapet-sim: %v", err)
		}
		if text, err = Rewrite(example, p); err != nil {
			t.Fatalf("build clapet-sim: %v", err)
		}
	}
	v, _ := builds.LoadOrStore(string(text), &built{})
	b, ok := v.(*built)
	if !ok {
		t.Fatalf("build clapet-sim: unexpected entry in the build cache")
		return ""
	}
	b.once.Do(func() { b.path, b.err = makeSim(t.Context(), root, text) })
	if b.err != nil {
		t.Fatalf("build clapet-sim with %s: %v", p, b.err)
	}
	return b.path
}

func makeSim(ctx context.Context, root string, policy []byte) (string, error) {
	base, err := buildDir()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(base, fmt.Sprintf("%.4x-", sha256.Sum256(policy)))
	if err != nil {
		return "", err
	}
	args := []string{"-C", filepath.Join(root, "clapet"), "BUILD=" + filepath.Join(dir, "build")}
	if policy != nil {
		file := filepath.Join(dir, "policy.toml")
		if err := os.WriteFile(file, policy, 0o600); err != nil {
			return "", err
		}
		args = append(args, "POLICY="+file)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), judge.BuildDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, "make", args...) //nolint:gosec // The arguments name the repository and new temporary files.
	// The make that runs the tests must not pass its settings on to this one.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return slices.Contains(
			[]string{"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "GNUMAKEFLAGS", "BUILD", "POLICY"}, name)
	})
	if output, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("make failed (%w):\n%s", err, output)
	}
	path := filepath.Join(dir, "build", "clapet-sim")
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("make wrote no clapet-sim: %w", err)
	}
	return path, nil
}

// Cleanup removes what this test process built. A TestMain calls it after the
// tests have run.
func Cleanup() error {
	dir, err := buildDir()
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// Record is one line of the simulator's audit log.
type Record struct {
	// Component is "ingress:<name>", "guard" or "egress:<name>".
	Component string
	// Message is the rest of the line: a word, or key=value pairs.
	Message string
}

var auditLine = regexp.MustCompile(`^[0-9]+\.[0-9]{3} ((?:ingress|egress):[a-z][a-z0-9-]*|guard) (.+)$`)

// ParseRecord reads one audit line: "<unix-seconds.millis> <component> <text>".
func ParseRecord(line string) (Record, error) {
	m := auditLine.FindStringSubmatch(line)
	if m == nil || strings.ContainsAny(line, "\r\n") {
		return Record{}, fmt.Errorf("not an audit record: %q", line)
	}
	return Record{Component: m[1], Message: m[2]}, nil
}

// Word is the first word of the message: "ready", "delivered", "rejected".
func (r Record) Word() string {
	word, _, _ := strings.Cut(r.Message, " ")
	return word
}

// Field is the value of key=value in the message, empty if there is none.
func (r Record) Field(key string) string {
	for _, part := range strings.Fields(r.Message) {
		if name, value, ok := strings.Cut(part, "="); ok && name == key {
			return value
		}
	}
	return ""
}

// Sim is a running clapet-sim.
type Sim struct {
	cmd    *exec.Cmd
	stderr lockedBuffer

	mu      sync.Mutex
	records []Record
	unread  []string // lines that are no audit record
	ended   bool
	changed chan struct{} // closed and replaced when something is added

	done     chan struct{} // closed when the output has ended
	stopOnce sync.Once
	stopErr  error
}

// Start runs the binary on an ingress spool for the interface source and two
// egress spools for high and low, in its own process group, and returns when
// every component has said it is ready. By then the flow directories exist,
// with their sent/ and rejected/. The test's end stops it.
func Start(t testing.TB, binary, source, high, low string, extra ...string) *Sim {
	t.Helper()
	args := append([]string{"--in", "source=" + source, "--out", "high=" + high, "--out", "low=" + low}, extra...)
	s := &Sim{changed: make(chan struct{}), done: make(chan struct{})}
	s.cmd = exec.CommandContext(context.WithoutCancel(t.Context()), binary, args...) //nolint:gosec // Running the built simulator is this package's purpose.
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	s.cmd.Stderr = &s.stderr
	// Once the group is dead nothing holds standard error; do not wait for ever
	// if something outside it does.
	s.cmd.WaitDelay = startDeadline
	stdout, err := s.cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("start clapet-sim: %v", err)
	}
	if err := s.cmd.Start(); err != nil {
		t.Fatalf("start clapet-sim: %v", err)
	}
	go s.read(stdout)
	t.Cleanup(func() { s.Stop(t) })
	for _, component := range components {
		s.WaitRecord(t, "clapet-sim to be ready: "+component, func(r Record) bool {
			return r.Component == component && r.Word() == "ready"
		})
	}
	return s
}

// read collects the audit records until the output ends.
func (s *Sim) read(stdout io.Reader) {
	defer close(s.done)
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		record, err := ParseRecord(scanner.Text())
		s.mu.Lock()
		if err != nil {
			s.unread = append(s.unread, scanner.Text())
		} else {
			s.records = append(s.records, record)
		}
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := scanner.Err(); err != nil {
		s.unread = append(s.unread, "reading: "+err.Error())
	}
	s.ended = true
	close(s.changed)
	s.changed = make(chan struct{})
}

// Records returns every audit record so far.
func (s *Sim) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.records)
}

// WaitRecord returns the first record, past or future, that matches.
func (s *Sim) WaitRecord(t testing.TB, what string, match func(Record) bool) Record {
	t.Helper()
	record, err := s.wait(startDeadline, match)
	if err != nil {
		t.Fatalf("waiting for %s: %v\n%s", what, err, s.log())
	}
	return record
}

func (s *Sim) wait(limit time.Duration, match func(Record) bool) (Record, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	seen := 0
	for {
		s.mu.Lock()
		records, changed, ended := s.records[seen:], s.changed, s.ended
		s.mu.Unlock()
		if i := slices.IndexFunc(records, match); i >= 0 {
			return records[i], nil
		}
		seen += len(records)
		if ended {
			return Record{}, errors.New("clapet-sim has ended")
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return Record{}, fmt.Errorf("no such record within %s", limit)
		}
	}
}

// log is what the simulator has written, for a failure message.
func (s *Sim) log() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	b.WriteString("clapet-sim audit log:\n")
	for _, r := range s.records {
		fmt.Fprintf(&b, "  %s %s\n", r.Component, r.Message)
	}
	for _, line := range s.unread {
		fmt.Fprintf(&b, "  ? %s\n", line)
	}
	b.WriteString("standard error:\n" + s.stderr.tail(stderrKept))
	return b.String()
}

// lockedBuffer is standard error, written while the tests may read it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) tail(n int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return s
}

// Stop kills the simulator's process group and returns when every process of it
// has closed its output, so that none of them changes a spool afterwards.
// Stopping twice does nothing.
func (s *Sim) Stop(t testing.TB) {
	t.Helper()
	s.stopOnce.Do(func() { s.stopErr = s.stop() })
	if s.stopErr != nil {
		t.Errorf("stop clapet-sim: %v", s.stopErr)
	}
}

func (s *Sim) stop() error {
	s.mu.Lock()
	early := s.ended
	s.mu.Unlock()
	if err := syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), startDeadline)
	defer cancel()
	select {
	case <-s.done:
	case <-ctx.Done():
		return errors.New("its output did not end after it was killed")
	}
	err := s.cmd.Wait()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return err
	}
	if early {
		return fmt.Errorf("it had ended on its own (%s)", s.cmd.ProcessState)
	}
	return nil
}
