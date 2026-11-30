package acceptance

// The bench of AT-12 and AT-15: the CDS adapter check program of
// docs/ACCEPTANCE.md section 4, against the real clapet-sim.
//
//	check submit  --spool <dir> --route <route> --transfer-id <id> --package <file>
//	              --size <bytes> --max-package-size <bytes>
//	check status  --spool <dir> --route <route> --transfer-id <id>
//	check receive --spool <dir> --dest <dir> --quarantine <dir> --max-package-size <bytes>
//
// Nothing here is "delivered": a file clapet releases into an egress spool, and
// a file in sent/, say only how far a package got through the CDS.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	// adapterPackage is the program under test of AT-12 and AT-15.
	adapterPackage = "./integration/cds/check"

	high = "HIGH"
	low  = "LOW"

	pending   = "PENDING"
	submitted = "CDS_SUBMITTED"
	rejected  = "TRANSFER_FAILED"
	unknown   = "UNKNOWN"

	// usualLimit is the configured limit where the limit is not what is tested.
	usualLimit = uint64(1 << 20)
)

// flowOf is the flow directory of a route.
func flowOf(route string) string {
	if route == high {
		return cdssim.RouteHigh
	}
	return cdssim.RouteLow
}

// cdsBench is one set of directories: the ingress spool, the egress spools of
// both routes, a destination and a quarantine directory, and packages to send.
type cdsBench struct {
	t    testing.TB
	prog judge.Program
	// root holds everything below; nothing in it is inside another of the
	// spools, destinations and quarantine.
	root, spool, high, low, dest, quarantine, packages string
	// queued are the packages submitted and not yet seen to arrive, in order.
	queued []parcel
	runs   int
}

// parcel is one package a test sends.
type parcel struct {
	id, route string
	content   []byte
}

func newCDSBench(t testing.TB, prog judge.Program) *cdsBench {
	t.Helper()
	root := t.TempDir()
	b := &cdsBench{
		t: t, prog: prog, root: root,
		spool: filepath.Join(root, "source"), high: filepath.Join(root, "high"), low: filepath.Join(root, "low"),
		dest: filepath.Join(root, "destination"), quarantine: filepath.Join(root, "quarantine"),
		packages: filepath.Join(root, "packages"),
	}
	b.mkdir(b.spool, b.high, b.low, b.dest, b.quarantine, b.packages)
	return b
}

func (b *cdsBench) check(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatalf("preparing the test: %v", err)
	}
}

func (b *cdsBench) mkdir(dirs ...string) {
	b.t.Helper()
	for _, dir := range dirs {
		b.check(os.MkdirAll(dir, 0o700))
	}
}

func (b *cdsBench) write(path string, content []byte) {
	b.t.Helper()
	b.check(os.WriteFile(path, content, 0o600))
}

func (b *cdsBench) remove(paths ...string) {
	b.t.Helper()
	for _, path := range paths {
		b.check(os.RemoveAll(path))
	}
}

func (b *cdsBench) symlink(target, path string) {
	b.t.Helper()
	b.check(os.Symlink(target, path))
}

func (b *cdsBench) fifo(path string) {
	b.t.Helper()
	b.check(syscall.Mkfifo(path, 0o600))
}

// sparse writes a file of the size that takes no room until it is read.
func (b *cdsBench) sparse(path string, size uint64) {
	b.t.Helper()
	b.write(path, nil)
	b.check(os.Truncate(path, int64(size))) //nolint:gosec // Sizes are at most a little over 64 MiB.
}

// start starts clapet-sim on the bench's spools with the policy.
func (b *cdsBench) start(policy cdssim.Policy) *cdssim.Sim {
	b.t.Helper()
	return cdssim.Start(b.t, cdssim.Build(b.t, policy), b.spool, b.high, b.low)
}

// layout has clapet-sim make the flow directories and the egress spools, and
// stops it, so that nothing but the program under test changes them.
func (b *cdsBench) layout() {
	b.t.Helper()
	b.start(nil).Stop(b.t)
}

// parcel returns a new package for the route.
func (b *cdsBench) parcel(route, seed string, size int) parcel {
	return parcel{id: records.NewTransferID(seed).String(), route: route, content: records.Content(seed, size)}
}

func (b *cdsBench) egress(route string) string {
	if route == high {
		return b.high
	}
	return b.low
}

// flowPath is the path of a name in the route's flow directory.
func (b *cdsBench) flowPath(route string, elements ...string) string {
	return filepath.Join(append([]string{b.spool, flowOf(route)}, elements...)...)
}

// invoke runs the program once with the command and the flags, given as pairs.
// Flags may come in any order, so the order differs from run to run.
func (b *cdsBench) invoke(label, command string, flags [][2]string) judge.Result {
	b.t.Helper()
	b.runs++
	flags = slices.Clone(flags)
	if len(flags) > 0 {
		turn := b.runs % len(flags)
		flags = append(flags[turn:], flags[:turn]...)
		if b.runs%2 == 0 {
			slices.Reverse(flags)
		}
	}
	args := []string{command}
	for _, flag := range flags {
		args = append(args, flag[0], flag[1])
	}
	result, err := b.prog.Invoke(b.t.Context(), args...)
	if err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	return result
}

// submission is the arguments of one submit.
type submission struct {
	spool, route, id, path, size, limit string
	// noLimit leaves --max-package-size out.
	noLimit bool
}

func (s submission) flags() [][2]string {
	flags := [][2]string{
		{"--spool", s.spool}, {"--route", s.route}, {"--transfer-id", s.id}, {"--package", s.path},
		{"--size", s.size},
	}
	if !s.noLimit {
		flags = append(flags, [2]string{"--max-package-size", s.limit})
	}
	return flags
}

func decimal(n uint64) string { return strconv.FormatUint(n, 10) }

// prepare writes the package's file and returns the arguments that submit it
// rightly.
func (b *cdsBench) prepare(p parcel, limit uint64) submission {
	b.t.Helper()
	b.runs++
	// Earlier package files go, so that comparing trees stays quick.
	earlier, err := filepath.Glob(filepath.Join(b.packages, "package-*"))
	b.check(err)
	b.remove(earlier...)
	path := filepath.Join(b.packages, "package-"+strconv.Itoa(b.runs))
	b.write(path, p.content)
	return submission{
		spool: b.spool, route: p.route, id: p.id, path: path,
		size: decimal(uint64(len(p.content))), limit: decimal(limit),
	}
}

// pendingLine is what a successful submit answers.
func pendingLine(route, id string, size int) map[string]any {
	return map[string]any{"status": pending, "transfer_id": id, "flow": flowOf(route), "size": size}
}

// entries lists a directory's names, sorted.
func (b *cdsBench) entries(dir string) []string {
	b.t.Helper()
	list, err := os.ReadDir(dir)
	b.check(err)
	names := []string{}
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	return names
}

// taken lists the names in a directory that a receive would take: every name
// but those the adapter ignores. Under an ignored name a program may keep
// something of its own in an egress spool, such as a lock file.
func (b *cdsBench) taken(dir string) []string {
	b.t.Helper()
	return slices.DeleteFunc(b.entries(dir), temporary)
}

// holds fails the test unless the file at path is a regular file with exactly
// this content.
func (b *cdsBench) holds(label, path string, content []byte) {
	b.t.Helper()
	node, err := judge.ReadNode(path)
	if err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	b.isContent(label, path, node, content)
}

// isContent fails the test unless the node read from path is a regular file
// with exactly this content.
func (b *cdsBench) isContent(label, path string, got judge.Node, content []byte) {
	b.t.Helper()
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	if !got.Mode.IsRegular() || got.Size != int64(len(content)) || got.Digest != digest {
		b.t.Fatalf("%s: %s is %s, want a regular file of %d bytes, sha256 %.12s",
			label, path, got, len(content), digest)
	}
}

// directories returns every directory under root, root included, links not
// followed.
func (b *cdsBench) directories(root string) []string {
	b.t.Helper()
	dirs := []string{root}
	for i := 0; i < len(dirs); i++ {
		list, err := os.ReadDir(dirs[i])
		b.check(err)
		for _, entry := range list {
			if entry.IsDir() {
				dirs = append(dirs, dirs[i]+string(filepath.Separator)+entry.Name())
			}
		}
	}
	return dirs
}

// untouched watches everything on the bench and returns a function that fails
// the test if anything was created, changed, renamed or removed meanwhile, also
// if it was put back.
func (b *cdsBench) untouched() func(label string) {
	b.t.Helper()
	watch := judge.Watch(b.t, b.directories(b.root)...)
	return func(label string) {
		b.t.Helper()
		events := watch.Events(b.t)
		watch.Close(b.t)
		if len(events) != 0 {
			b.t.Fatalf("%s: nothing may change, but %s", label, events[0])
		}
	}
}

// accept submits a package rightly and expects it in its flow directory,
// complete: waiting there, or, if the device is running, already sent. The
// package is queued for the device.
func (b *cdsBench) accept(label string, p parcel, limit uint64) {
	b.t.Helper()
	b.acceptTo(label, p, limit, "sent")
}

// acceptTo is accept for a package a running device moves on to the directory
// end of its flow: "sent", or "rejected" for one over the device's own limit.
func (b *cdsBench) acceptTo(label string, p parcel, limit uint64, end string) {
	b.t.Helper()
	s := b.prepare(p, limit)
	flow := b.flowPath(p.route)
	packageFile := judge.Unchanged(b.t, b.packages)
	before := b.entries(flow)
	if err := b.invoke(label, "submit", s.flags()).Accepts(pendingLine(p.route, p.id, len(p.content))); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	// A running device may already have moved the file on.
	path := b.flowPath(p.route, p.id+".pkg")
	node, err := judge.ReadNode(path)
	if errors.Is(err, fs.ErrNotExist) {
		path = b.flowPath(p.route, end, p.id+".pkg")
		judge.WaitFor(b.t, path, label+": the submitted package")
		node, err = judge.ReadNode(path)
	}
	if err != nil {
		b.t.Fatalf("%s: the submitted package: %v", label, err)
	}
	b.isContent(label+": the submitted package", path, node, p.content)
	for _, name := range b.entries(flow) {
		if !slices.Contains(before, name) && name != p.id+".pkg" {
			b.t.Fatalf("%s: submit left %q in the flow directory", label, name)
		}
	}
	other := high
	if p.route == high {
		other = low
	}
	b.check(filepath.WalkDir(b.flowPath(other), func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // the device moved it while we looked
		}
		if err == nil && strings.Contains(d.Name(), p.id) {
			b.t.Fatalf("%s: submit may not touch the other flow directory: %s", label, path)
		}
		return err
	}))
	packageFile(label + ": submit may not change the package file")
	b.queued = append(b.queued, p)
}

// temporary reports whether a name is one the device ignores.
func temporary(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp")
}

// acceptWatched is accept with the device stopped, also watching every change on
// the bench: the package is written under a temporary name in its flow directory
// and renamed to <id>.pkg, which is never created or written in place, and
// afterwards nothing else is new. The program may close the file after it has
// renamed it. Once <id>.pkg has its name nothing on the bench is written, under
// any name: which names are links to the package the events do not say.
//
// A refused submit changes nothing in the spool at any moment. Of an accepted one
// the contract says that it leaves no other entry and never touches the other
// flow, so a temporary name that comes and goes elsewhere in the spool, such as
// a lock file, is allowed here.
func (b *cdsBench) acceptWatched(label string, p parcel, limit uint64) {
	b.t.Helper()
	s := b.prepare(p, limit)
	flow := b.flowPath(p.route)
	aside := []string{b.spool, b.flowPath(p.route, "sent"), b.flowPath(p.route, "rejected")}
	final := p.id + ".pkg"
	watch := judge.Watch(b.t, b.directories(b.root)...)
	if err := b.invoke(label, "submit", s.flags()).Accepts(pendingLine(p.route, p.id, len(p.content))); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	events := watch.Events(b.t)
	watch.Close(b.t)
	renamedFrom := map[uint32]string{} // temporary names renamed in the flow
	there := map[string]bool{}         // the paths the program added and left
	arrived := 0
	for _, e := range events {
		passing := slices.Contains(aside, e.Dir) && temporary(e.Name)
		if e.Dir != flow && !passing {
			b.t.Fatalf("%s: submit may change only the flow directory %s, but %s", label, flowOf(p.route), e)
		}
		if arrived > 0 && e.Mask&syscall.IN_MODIFY != 0 {
			b.t.Fatalf("%s: %s must be complete when it gets its name, but after it had its name %s: %v",
				label, final, e, events)
		}
		switch {
		case e.Name == "":
			b.t.Fatalf("%s: submit may not change a directory itself, but %s", label, e)
		case e.Dir == flow && e.Name == final:
			if e.Mask&(syscall.IN_CREATE|syscall.IN_MODIFY|syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0 {
				b.t.Fatalf("%s: %s may appear only by a rename, but %s", label, final, e)
			}
			if e.Mask&syscall.IN_MOVED_TO != 0 {
				arrived++
				if _, ok := renamedFrom[e.Cookie]; !ok {
					b.t.Fatalf("%s: %s was not renamed from a temporary file in its flow directory: %v",
						label, final, events)
				}
			}
		case !temporary(e.Name):
			b.t.Fatalf("%s: a name the device does not ignore was used: %s", label, e)
		case e.Dir == flow && e.Mask&syscall.IN_MOVED_FROM != 0:
			renamedFrom[e.Cookie] = e.Name
		}
		path := filepath.Join(e.Dir, e.Name)
		switch {
		case e.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
			there[path] = true
		case e.Mask&(syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0:
			delete(there, path)
		}
	}
	if arrived != 1 {
		b.t.Fatalf("%s: %s was renamed into place %d times: %v", label, final, arrived, events)
	}
	if len(there) != 1 || !there[filepath.Join(flow, final)] {
		b.t.Fatalf("%s: submit must leave %s and nothing else, not %q", label, final,
			slices.Sorted(maps.Keys(there)))
	}
	b.holds(label+": the submitted package", b.flowPath(p.route, final), p.content)
	b.queued = append(b.queued, p)
}

// goodSubmit is the good case after a refusal of a submit: a new package for
// the route, which must be the only thing the program adds anywhere.
func (b *cdsBench) goodSubmit(label, route string) {
	b.t.Helper()
	b.runs++
	p := b.parcel(route, label+" good "+strconv.Itoa(b.runs), 300)
	b.acceptWatched(label+": the good case after the refusal", p, usualLimit)
}

// refuseSubmit expects the submission refused with the code and the bench left
// exactly as it was, then restores what the test broke and shows the good case.
func (b *cdsBench) refuseSubmit(label, code string, s submission, restore func()) {
	b.t.Helper()
	untouched := b.untouched()
	if err := b.invoke(label, "submit", s.flags()).RefusesWith(code); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	untouched(label + ": a refused submit changes nothing, at any moment")
	if restore != nil {
		restore()
	}
	b.goodSubmit(label, high)
}

// crossQueued starts the device and expects every queued package, and nothing
// else, to cross to its own route's egress spool exactly once. The word the
// device uses for releasing a file is not delivery.
//
// The device lets a flow burst 400 cells above its rate and drops what is over.
// A small package takes two, so a test queues well under 200 packages for one
// start of the device, and none can then be lost however busy the host is.
func (b *cdsBench) crossQueued(label string) {
	b.t.Helper()
	b.flowsHold(label+": waiting for the device", b.queued)
	sim := b.start(nil)
	b.arrive(label, sim, b.queued)
	sim.Stop(b.t)
}

// flowsHold fails the test unless the packages waiting in the flow directories
// are exactly these.
func (b *cdsBench) flowsHold(label string, waiting []parcel) {
	b.t.Helper()
	for _, route := range []string{high, low} {
		want := []string{"rejected", "sent"}
		for _, p := range waiting {
			if p.route == route {
				want = append(want, p.id+".pkg")
			}
		}
		slices.Sort(want)
		if got := b.entries(b.flowPath(route)); !slices.Equal(got, want) {
			b.t.Fatalf("%s: %s holds %q, want %q", label, flowOf(route), got, want)
		}
	}
}

// arrive waits until every package has been released at its route's egress side
// and moved to sent/, and checks that nothing else was.
func (b *cdsBench) arrive(label string, sim *cdssim.Sim, parcels []parcel) {
	b.t.Helper()
	want := map[string][]string{high: {}, low: {}}
	for _, p := range parcels {
		released := filepath.Join(b.egress(p.route), p.id+".pkg")
		judge.WaitFor(b.t, released, label+": the package at the "+p.route+" egress side")
		judge.WaitFor(b.t, b.flowPath(p.route, "sent", p.id+".pkg"), label+": the package in sent/")
		sim.WaitRecord(b.t, label+": the record of the release", func(r cdssim.Record) bool {
			return r.Word() == "delivered" && r.Field("id") == p.id
		})
		b.holds(label+": the package at the egress side", released, p.content)
		want[p.route] = append(want[p.route], p.id+".pkg")
	}
	for _, route := range []string{high, low} {
		slices.Sort(want[route])
		if got := b.taken(b.egress(route)); !slices.Equal(got, want[route]) {
			b.t.Fatalf("%s: the %s egress spool holds %q, want %q", label, route, got, want[route])
		}
		if got := b.entries(b.flowPath(route, "rejected")); len(got) != 0 {
			b.t.Fatalf("%s: the device rejected %q from %s", label, got, flowOf(route))
		}
	}
}

// statusFlags asks for the status of a transfer on a route.
func (b *cdsBench) statusFlags(spool, route, id string) [][2]string {
	return [][2]string{{"--spool", spool}, {"--route", route}, {"--transfer-id", id}}
}

// status expects this answer and no change anywhere on the bench. It is for a
// bench whose device is stopped.
func (b *cdsBench) status(label, route, id, want string) {
	b.t.Helper()
	untouched := b.untouched()
	b.statusRunning(label, route, id, want)
	untouched(label + ": status changes nothing")
}

// statusRunning expects this answer while the device may be at work.
func (b *cdsBench) statusRunning(label, route, id, want string) {
	b.t.Helper()
	result := b.invoke(label, "status", b.statusFlags(b.spool, route, id))
	if err := result.Accepts(map[string]any{"status": want, "transfer_id": id}); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
}

// reception is the arguments of one receive.
type reception struct {
	spool, dest, quarantine, limit string
	noLimit                        bool
}

func (r reception) flags() [][2]string {
	flags := [][2]string{{"--spool", r.spool}, {"--dest", r.dest}, {"--quarantine", r.quarantine}}
	if !r.noLimit {
		flags = append(flags, [2]string{"--max-package-size", r.limit})
	}
	return flags
}

// receiving is the ordinary receive from a route's egress spool.
func (b *cdsBench) receiving(route string, limit uint64) reception {
	return reception{spool: b.egress(route), dest: b.dest, quarantine: b.quarantine, limit: decimal(limit)}
}

// expected is what a receive must report, by entry name in the spool.
type expected struct {
	received, duplicates []string
	refused              map[string]string // name to code
}

// line is the answer that reports exactly this, each array sorted by name.
func (e expected) line(sizes map[string]int64) map[string]any {
	received, duplicates, refused := []any{}, []any{}, []any{}
	for _, name := range slices.Sorted(slices.Values(e.received)) {
		received = append(received, map[string]any{"name": name, "size": sizes[name]})
	}
	for _, name := range slices.Sorted(slices.Values(e.duplicates)) {
		duplicates = append(duplicates, map[string]any{"name": name})
	}
	names := make([]string, 0, len(e.refused))
	for name := range e.refused {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		refused = append(refused, map[string]any{"name": name, "code": e.refused[name]})
	}
	return map[string]any{"received": received, "duplicates": duplicates, "refused": refused}
}

// without returns the tree with the named top-level entries and what is under
// them left out.
func without(tree judge.Tree, names ...string) judge.Tree {
	out := judge.Tree{}
	for path, node := range tree {
		top, _, _ := strings.Cut(path, "/")
		if !slices.Contains(names, top) {
			out[path] = node
		}
	}
	return out
}

// receive runs one receive and holds the program to the whole of its answer:
// the line and the exit status; every entry named moved or removed as the
// answer says and every other one left; received files appearing in the
// destination complete and replacing nothing; refused entries, themselves, in
// the quarantine under names of their own with their content, replacing
// nothing; each received or refused entry there before it left the spool, and
// not written afterwards under any name that may be it; the destination
// otherwise unchanged. What else a program may put in the
// quarantine directory the contract does not say, so it is not judged.
func (b *cdsBench) receive(label string, r reception, want expected) {
	t := b.t
	t.Helper()
	handled := slices.Concat(want.received, want.duplicates, slices.Sorted(maps.Keys(want.refused)))
	spoolBefore, err := judge.ListTree(r.spool)
	b.check(err)
	destBefore, err := judge.ListTree(r.dest)
	b.check(err)
	quarantineBefore, err := judge.ListTree(r.quarantine)
	b.check(err)
	sizes := map[string]int64{}
	contents := map[string]string{}
	for _, name := range handled {
		content, err := judge.Content(filepath.Join(r.spool, name))
		if err != nil {
			t.Fatalf("%s: the test names an entry that is not in the spool: %v", label, err)
		}
		contents[name], sizes[name] = content, spoolBefore[name].Size
	}
	from, err := filepath.EvalSymlinks(r.spool)
	b.check(err)
	dest, err := filepath.EvalSymlinks(r.dest)
	b.check(err)
	quarantine, err := filepath.EvalSymlinks(r.quarantine)
	b.check(err)
	// One watch on all three, so that what happens in one is in order with what
	// happens in the others.
	watch := judge.Watch(t, from, dest, quarantine)
	// Nothing else on the bench is receive's to change: not the ingress spool,
	// and not the other route's egress spool.
	untouchable := []string{b.spool, b.packages}
	for _, egress := range []string{b.high, b.low} {
		if resolved, err := filepath.EvalSymlinks(egress); err != nil || resolved != from {
			untouchable = append(untouchable, egress)
		}
	}
	others := judge.UnchangedListing(t, untouchable...)

	result := b.invoke(label, "receive", r.flags())
	status := judge.Accepted
	if len(want.refused) > 0 {
		status = judge.Refused
	}
	if err := result.Expect(status, want.line(sizes)); err != nil {
		t.Fatalf("%s: %v", label, err)
	}

	// The spool: what was handled has left it, and what else was there is as it
	// was. A new entry under a name that is ignored takes nothing away.
	spoolAfter, err := judge.ListTree(r.spool)
	b.check(err)
	for _, name := range handled {
		if _, there := spoolAfter[name]; there {
			t.Fatalf("%s: %q is still in the spool", label, name)
		}
	}
	for path := range spoolAfter {
		top, _, _ := strings.Cut(path, "/")
		if _, there := spoolBefore[top]; !there && temporary(top) {
			delete(spoolAfter, path)
		}
	}
	if d := judge.Diff(without(spoolBefore, handled...), spoolAfter); len(d) != 0 {
		t.Fatalf("%s: the rest of the spool changed:\n  %s", label, strings.Join(d, "\n  "))
	}

	// The destination: exactly the received files are new, complete.
	events := watch.Events(t)
	watch.Close(t)
	appeared := map[string]int{}
	for _, e := range events {
		if e.Dir != dest || !slices.Contains(want.received, e.Name) {
			continue
		}
		if e.Mask&(syscall.IN_MODIFY|syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0 {
			t.Fatalf("%s: %q must appear in the destination atomically and complete, but %s", label, e.Name, e)
		}
		if e.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
			appeared[e.Name]++
		}
	}
	destAfter, err := judge.ListTree(r.dest)
	b.check(err)
	for _, name := range want.received {
		if _, there := destBefore[name]; there {
			t.Fatalf("%s: the test expects %q received over an entry of the destination", label, name)
		}
		got, err := judge.Content(filepath.Join(r.dest, name))
		if _, there := destAfter[name]; !there || err != nil || got != contents[name] {
			t.Fatalf("%s: the destination holds %q (%v) for %q, want the file that was in the spool: %q",
				label, got, err, name, contents[name])
		}
		if appeared[name] != 1 {
			t.Fatalf("%s: %q appeared %d times in the destination", label, name, appeared[name])
		}
	}
	if d := judge.Diff(destBefore, without(destAfter, want.received...)); len(d) != 0 {
		t.Fatalf("%s: the destination changed otherwise:\n  %s", label, strings.Join(d, "\n  "))
	}

	// The quarantine: a new entry for each refused one, with its content, and
	// nothing there before changed or replaced.
	quarantineAfter, err := judge.ListTree(r.quarantine)
	b.check(err)
	var added []string
	for path := range quarantineAfter {
		top, _, nested := strings.Cut(path, "/")
		if _, there := quarantineBefore[top]; !there && !nested {
			added = append(added, path)
		}
	}
	if d := judge.Diff(quarantineBefore, without(quarantineAfter, added...)); len(d) != 0 {
		t.Fatalf("%s: what was in quarantine changed:\n  %s", label, strings.Join(d, "\n  "))
	}
	slices.Sort(added)
	var found []string
	for _, name := range added {
		content, err := judge.Content(filepath.Join(r.quarantine, name))
		b.check(err)
		found = append(found, content)
	}
	left := slices.Clone(found)
	for _, name := range slices.Sorted(maps.Keys(want.refused)) {
		i := slices.Index(left, contents[name])
		if i < 0 {
			t.Fatalf("%s: %q is not in quarantine: new there are %q %q, want the entry itself, %q",
				label, name, added, found, contents[name])
		}
		left = slices.Delete(left, i, i+1) // each stands for one entry
	}

	// The order: an entry leaves the spool only once it is where it goes, so
	// that a run that stops anywhere has lost nothing.
	var stores []judge.Store
	for _, name := range want.received {
		stores = append(stores, judge.Store{Name: name, To: dest, As: []string{name}, Named: true})
	}
	for _, name := range slices.Sorted(maps.Keys(want.refused)) {
		var as []string
		for i, content := range found {
			if content == contents[name] {
				as = append(as, added[i])
			}
		}
		stores = append(stores, judge.Store{Name: name, To: quarantine, As: as})
	}
	if err := judge.KeptUntilStored(events, from, stores); err != nil {
		t.Fatalf("%s: %v: %v", label, err, events)
	}
	// And it is complete then: nothing that may be it is written afterwards.
	if err := judge.NotWrittenOnceStored(events, from, stores); err != nil {
		t.Fatalf("%s: %v: %v", label, err, events)
	}
	others(label + ": receive may change only its three directories")
}

// goodReceive is the good case after a refusal of receive: a complete package
// put in the route's egress spool arrives, once, and nothing else does.
func (b *cdsBench) goodReceive(label, route string) {
	b.t.Helper()
	b.runs++
	p := b.parcel(route, label+" good receive "+strconv.Itoa(b.runs), 500)
	name := p.id + ".pkg"
	b.write(filepath.Join(b.egress(route), name), p.content)
	label += ": the good case after the refusal"
	b.receive(label, b.receiving(route, usualLimit), expected{received: []string{name}})
}

// refuseReceive expects a receive refused as a whole: nothing read or moved.
func (b *cdsBench) refuseReceive(label, code string, r reception) {
	b.t.Helper()
	untouched := b.untouched()
	if err := b.invoke(label, "receive", r.flags()).RefusesWith(code); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	untouched(label + ": a refused receive reads and moves nothing")
}
