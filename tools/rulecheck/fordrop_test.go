package main

import (
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	forDropTest   = "tests/acceptance/at996_test.go"
	forDropNetkit = "tests/acceptance/netkit/netkit.go"
	forDropMod    = "module example.com/m\n\ngo 1.27.0\n"
	netkitImport  = `"example.com/m/tests/acceptance/netkit"`
)

// netkitBase is a small netkit, and netkitHead the same with ForDrop.
const netkitBase = `package netkit

import "testing"

type Option func(*int)

type Identity struct{ Name string }

type Authority struct{ Name string }

func NewAuthority(t testing.TB, name string) Authority { return Authority{name} }

func Expired() Option { return func(*int) {} }

func (a Authority) Client(t testing.TB, role string, options ...Option) Identity {
	t.Helper()
	if role == "" {
		t.Fatalf("no role")
	}
	return Identity{role}
}

func (a Authority) Server(t testing.TB, options ...Option) Identity { return Identity{"server"} }

type Other struct{}

func (Other) Client(t testing.TB, role string, options ...Option) Identity { return Identity{role} }
`

const netkitHead = netkitBase + `
func ForDrop(t testing.TB, drop string) Option {
	t.Helper()
	if drop == "" {
		t.Fatalf("no drop")
	}
	return func(*int) {}
}
`

// at996 is a judged test whose certificates are made in a helper, in the
// literal of a loop and in a condition.
const at996 = `package acceptance

import (
	"testing"

	"example.com/m/tests/acceptance/netkit"
)

type bench struct {
	t               testing.TB
	ca              netkit.Authority
	server, gateway netkit.Identity
}

func (b *bench) dropName() string { return "high" }

func (b *bench) serves(label string) {
	b.t.Helper()
	if b.gateway.Name != label {
		b.t.Fatalf("%s", label)
	}
}

func start(t testing.TB, ca netkit.Authority) *bench {
	b := &bench{t: t, ca: ca}
	b.server, b.gateway = b.ca.Server(t), b.ca.Client(t, "gateway")
	b.gateway = ca.Client(t, "management")
	return b
}

func Test_AT_996(t *testing.T) {
	b := start(t, netkit.NewAuthority(t, "one"))
	b.serves("management")
	elsewhere := netkit.NewAuthority(t, "another")
	expired := b.ca.Client(t, "gateway", netkit.Expired())
	for _, c := range []struct {
		label    string
		identity netkit.Identity
	}{
		{"elsewhere", elsewhere.Client(t, "gateway")},
		{"expired", expired},
	} {
		b.gateway = c.identity
		b.serves(c.label)
	}
	if b.ca.Client(t, "promotion").Name != "promotion" {
		t.Errorf("not promotion")
	}
}
`

// forDropEdits is the approved edit, at every kind of place it is made.
var forDropEdits = [][2]string{
	{`b.ca.Client(t, "gateway")` + "\n", `b.ca.Client(t, "gateway", netkit.ForDrop(t, b.dropName()))` + "\n"},
	{`ca.Client(t, "management")`, `ca.Client(t, "management", netkit.ForDrop(t, "high"))`},
	{`netkit.Expired())`, `netkit.Expired(), netkit.ForDrop(t, b.dropName()))`},
	{`elsewhere.Client(t, "gateway")`, `elsewhere.Client(t, "gateway", netkit.ForDrop(t, b.dropName()))`},
	{`b.ca.Client(t, "promotion")`, `b.ca.Client(t, "promotion", netkit.ForDrop(t, "high"))`},
}

func edited(t *testing.T, src string, edits ...[2]string) string {
	t.Helper()
	for _, e := range edits {
		next := strings.Replace(src, e[0], e[1], 1)
		if next == src {
			t.Fatalf("fixture edit %q did not apply", e[0])
		}
		src = next
	}
	return src
}

// forDropFindings compares two trees, of which head has the go.mod given.
func forDropFindings(t *testing.T, mod string, base, head map[string]string) []string {
	t.Helper()
	root, old := t.TempDir(), t.TempDir()
	writeTree(t, old, base)
	writeTree(t, root, head)
	if mod != "" {
		writeTree(t, root, map[string]string{"go.mod": mod})
	}
	fs, err := judged(root, old, []string{"AT-996"})
	if err != nil {
		t.Fatalf("judged: %v", err)
	}
	var lines []string
	for _, f := range fs {
		lines = append(lines, f.String())
	}
	return lines
}

func wantFinding(t *testing.T, got []string, want string) {
	t.Helper()
	if want == "" {
		if len(got) != 0 {
			t.Fatalf("findings %q, want none", got)
		}
		return
	}
	if !slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, want) }) {
		t.Fatalf("findings %q, want one that says %q", got, want)
	}
}

func TestJudgedForDrop(t *testing.T) {
	const (
		management = `ca.Client(t, "management")`
		lost       = `BASE's check "ca.Client(t, \"management\")"`
		dropArg    = `netkit.ForDrop(t, "high")`
	)
	to := func(call string) [][2]string { return [][2]string{{management, call}} }
	all := func(more ...[2]string) [][2]string { return append(slices.Clone(forDropEdits), more...) }
	for name, c := range map[string]struct {
		before [][2]string // made in at996 at BASE and in the change
		edits  [][2]string // made in the change only
		add    string      // declarations the change appends
		want   string      // a part of a finding, or "" for no finding
	}{
		"added at every place": {edits: all()},
		"added at one place":   {edits: to(`ca.Client(t, "management", ` + dropArg + `)`)},
		"import renamed": {edits: append(to(`ca.Client(t, "management", nk.ForDrop(t, "high"))`),
			[2]string{"\t" + netkitImport, "\t" + netkitImport + "\n\tnk " + netkitImport})},
		"another option":             {edits: to(`ca.Client(t, "management", netkit.Expired())`), want: lost},
		"two arguments, it is last":  {edits: to(`ca.Client(t, "management", netkit.Expired(), ` + dropArg + `)`), want: lost},
		"two arguments, it is first": {edits: to(`ca.Client(t, "management", ` + dropArg + `, netkit.Expired())`), want: lost},
		"added twice":                {edits: to(`ca.Client(t, "management", ` + dropArg + `, ` + dropArg + `)`), want: lost},
		"not last": {edits: [][2]string{{`netkit.Expired())`, dropArg + `, netkit.Expired())`}},
			want: `BASE's check "b.ca.Client(t, \"gateway\", netkit.Expired())"`},
		"in place of an argument": {edits: [][2]string{{`netkit.Expired())`, dropArg + `)`}},
			want: `BASE's check "b.ca.Client(t, \"gateway\", netkit.Expired())"`},
		"an argument removed": {edits: [][2]string{{`"gateway", netkit.Expired())`, `"gateway")`}},
			want: `BASE's check "b.ca.Client(t, \"gateway\", netkit.Expired())"`},
		"role changed":          {edits: to(`ca.Client(t, "gateway", ` + dropArg + `)`), want: lost},
		"testing value changed": {edits: to(`ca.Client(b.t, "management", ` + dropArg + `)`), want: lost},
		"authority changed":     {edits: to(`b.ca.Client(t, "management", ` + dropArg + `)`), want: lost},
		"a slice of options":    {edits: to(`ca.Client(t, "management", []netkit.Option{` + dropArg + `}...)`), want: lost},
		"with a function literal": {edits: to(
			`ca.Client(t, "management", netkit.ForDrop(t, func() string { return "high" }()))`), want: lost},
		"on another method": {edits: [][2]string{{`b.ca.Server(t)`, `b.ca.Server(t, ` + dropArg + `)`}},
			want: `BASE's check "b.ca.Server(t)"`},
		"on a function": {
			before: [][2]string{{management, `Client(t, "management")`},
				{"func start(", "func Client(t testing.TB, role string, _ ...netkit.Option) (i netkit.Identity) { return }\n\nfunc start("}},
			edits: [][2]string{{`Client(t, "management")`, `Client(t, "management", ` + dropArg + `)`}},
			want:  `BASE's check "Client(t, \"management\")"`},
		"on another type's Client": {
			before: [][2]string{{management, `fake{}.Client(t, "management")`},
				{"func start(", "type fake struct{}\n\nfunc (fake) Client(testing.TB, string, ...netkit.Option) (i netkit.Identity) { return }\n\nfunc start("}},
			edits: [][2]string{{`Client(t, "management")`, `Client(t, "management", ` + dropArg + `)`}},
			want:  `BASE's check "fake{}.Client(t, \"management\")"`},
		"on a local Authority": {
			before: [][2]string{{management, `Authority{}.Client(t, "management")`},
				{"func start(", "type Authority struct{}\n\nfunc (Authority) Client(testing.TB, string, ...netkit.Option) (i netkit.Identity) { return }\n\nfunc start("}},
			edits: [][2]string{{`Client(t, "management")`, `Client(t, "management", ` + dropArg + `)`}},
			want:  `BASE's check "Authority{}.Client(t, \"management\")"`},
		"on another netkit type's Client": {
			before: to(`netkit.Other{}.Client(t, "management")`),
			edits:  [][2]string{{`Client(t, "management")`, `Client(t, "management", ` + dropArg + `)`}},
			want:   `BASE's check "netkit.Other{}.Client(t, \"management\")"`},
		"the call made once more": {
			before: [][2]string{{"b.gateway = " + management, management}},
			edits:  [][2]string{{management, "ca.Client(t, \"management\", " + dropArg + ")\n\tca.Client(t, \"management\", " + dropArg + ")"}},
			want:   lost},
		"a local function of the name": {edits: to(`ca.Client(t, "management", ForDrop(t, "high"))`),
			add: "\nfunc ForDrop(testing.TB, string) netkit.Option { return netkit.Expired() }\n", want: lost},
		"a variable with the package's name": {edits: to(`ca.Client(t, "management", netkit.ForDrop(t, "high"))`),
			before: [][2]string{{"func start(t testing.TB, ca netkit.Authority)", "func start(t testing.TB, ca netkit.Authority, netkit kit)"},
				{`start(t, netkit.NewAuthority(t, "one"))`, `start(t, netkit.NewAuthority(t, "one"), kit{})`},
				{"func start(", "type kit struct{}\n\nfunc (kit) ForDrop(testing.TB, string) (o netkit.Option) { return }\n\nfunc start("}},
			want: lost},
		"another package of the name": {edits: append(to(`ca.Client(t, "management", fake.ForDrop(t, "high"))`),
			[2]string{"\t" + netkitImport, "\t" + netkitImport + "\n\tfake \"example.com/m/tests/acceptance/other/netkit\""}), want: lost},
		"another module's netkit": {edits: append(to(`ca.Client(t, "management", fake.ForDrop(t, "high"))`),
			[2]string{"\t" + netkitImport, "\t" + netkitImport + "\n\tfake \"example.org/m/tests/acceptance/netkit\""}), want: lost},
		"argument changed": {before: to(`ca.Client(t, "management", ` + dropArg + `)`),
			edits: [][2]string{{dropArg, `netkit.ForDrop(t, "low")`}},
			want:  `BASE's check "ca.Client(t, \"management\", netkit.ForDrop(t, \"high\"))"`},
		"argument taken away": {before: to(`ca.Client(t, "management", ` + dropArg + `)`),
			edits: [][2]string{{", " + dropArg, ""}},
			want:  `the change gives b "ca.Client(t, \"management\")"`},
		"a second one added": {before: to(`ca.Client(t, "management", ` + dropArg + `)`),
			edits: [][2]string{{dropArg, dropArg + `, netkit.ForDrop(t, "low")`}},
			want:  `BASE's check "ca.Client(t, \"management\", netkit.ForDrop(t, \"high\"))"`},
		"and the call under a condition": {edits: all([2]string{"\tb.gateway = ca.Client", "\tif b.dropName() == \"\" {\n\t\treturn b\n\t}\n\tb.gateway = ca.Client"}),
			want: lost},
		"and a failure made a log": {edits: all([2]string{`t.Errorf("not promotion")`, `t.Logf("not promotion")`}),
			want: "its t.Errorf became t.Logf"},
		"and a check dropped": {edits: all([2]string{"\tb.serves(\"management\")\n", ""}),
			want: `BASE's check "b.serves(\"management\")"`},
		"and the condition changed": {edits: all([2]string{`.Name != "promotion"`, `.Name == "x"`}),
			want: "no longer runs as it did"},
		"and a case dropped": {edits: all([2]string{"\t\t{\"expired\", expired},\n", ""}),
			want: `BASE's check "b.serves(c.label)"`},
	} {
		t.Run(name, func(t *testing.T) {
			base := edited(t, at996, c.before...)
			old := map[string]string{forDropTest: base, forDropNetkit: netkitBase}
			if len(c.before) > 0 {
				old[forDropNetkit] = netkitHead
			}
			got := forDropFindings(t, forDropMod, old, map[string]string{
				forDropTest: edited(t, base, c.edits...) + c.add, forDropNetkit: netkitHead,
				"tests/acceptance/other/netkit/netkit.go": netkitHead,
			})
			wantFinding(t, got, c.want)
		})
	}
}

// An accepted edit leaves only the finding of an unrelated one.
func TestJudgedForDropHidesNothingElse(t *testing.T) {
	head := edited(t, at996, append(slices.Clone(forDropEdits),
		[2]string{"\tb.serves(\"management\")\n", ""})...)
	got := forDropFindings(t, forDropMod, map[string]string{forDropTest: at996, forDropNetkit: netkitBase},
		map[string]string{forDropTest: head, forDropNetkit: netkitHead})
	if len(got) != 1 {
		t.Fatalf("findings %q, want the dropped check alone", got)
	}
	wantFinding(t, got, `BASE's check "b.serves(\"management\")"`)
}

// Which netkit is the repository's own is said by go.mod. Without it, or with
// a netkit that has no such function, nothing is let pass.
func TestJudgedForDropNeedsTheRepositorysNetkit(t *testing.T) {
	base := map[string]string{forDropTest: at996, forDropNetkit: netkitBase}
	test := edited(t, at996, forDropEdits...)
	for name, c := range map[string]struct{ mod, netkit, want string }{
		"its own":        {forDropMod, netkitHead, ""},
		"no go.mod":      {"", netkitHead, "no longer runs as it did"},
		"no module line": {"go 1.27.0\n", netkitHead, "no longer runs as it did"},
		"another module": {"module example.org/m\n", netkitHead, "no longer runs as it did"},
		"no ForDrop":     {forDropMod, netkitBase, "no longer runs as it did"},
		"a variable":     {forDropMod, netkitBase + "\nvar ForDrop = func(testing.TB, string) Option { return nil }\n", "no longer runs as it did"},
	} {
		t.Run(name, func(t *testing.T) {
			wantFinding(t, forDropFindings(t, c.mod, base, map[string]string{forDropTest: test, forDropNetkit: c.netkit}), c.want)
		})
	}
}

// Packages that import each other do not compile; reading them still ends.
func TestJudgedForDropImportCycle(t *testing.T) {
	const other = "tests/acceptance/other/other.go"
	cyclic := edited(t, netkitHead, [2]string{`import "testing"`, "import (\n\t\"testing\"\n\n\t\"example.com/m/tests/acceptance/other\"\n)\n\nvar _ = other.X"})
	files := map[string]string{forDropTest: at996, forDropNetkit: cyclic,
		other: "package other\n\nimport " + netkitImport + "\n\nvar X = netkit.Expired()\n"}
	wantFinding(t, forDropFindings(t, forDropMod, files, files), "")
}

func TestModulePathUnreadable(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"go.mod/x": "", "tests/acceptance/doc.go": "package a\n"})
	if _, err := judged(root, t.TempDir(), nil); err == nil {
		t.Fatal("judged accepted a go.mod it could not read")
	}
}

// Only a package of the tree is imported, under the path asked for, whatever
// the path.
func FuzzTreeImporterImport(f *testing.F) {
	const own = "example.com/m/" + netkitDir
	for _, path := range []string{own, "", "testing", netkitDir, own + "/", own + "/../netkit",
		"example.org/m/" + netkitDir, "example.com/m/tests/acceptance"} {
		f.Add(path)
	}
	root := f.TempDir()
	if err := os.MkdirAll(filepath.Join(root, netkitDir), 0o750); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, forDropNetkit), []byte(netkitHead), 0o600); err != nil {
		f.Fatal(err)
	}
	tree, err := readTree(root)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, path string) {
		imp := &treeImporter{t: tree, module: "example.com/m", done: map[string]*types.Package{}}
		p, err := imp.Import(path)
		if path != own {
			if err == nil {
				t.Fatalf("%q was imported as %v", path, p)
			}
			return
		}
		if err != nil || p.Path() != own || p.Scope().Lookup("ForDrop") == nil {
			t.Fatalf("%q: package %v, error %v", path, p, err)
		}
	})
}
