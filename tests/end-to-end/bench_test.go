package endtoend

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/printer"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
)

// The sixteen steps and the two kinds of rejection the milestone asks for.
const (
	steps      = 16
	rejections = 2
)

func TestMain(m *testing.M) {
	code := m.Run()
	for _, cleanup := range []func() error{judge.Cleanup, cdssim.Cleanup} {
		if err := cleanup(); err != nil {
			fmt.Fprintln(os.Stderr, "end-to-end:", err)
			os.Exit(1)
		}
	}
	os.Exit(code)
}

// demo is the bench of one run: its directories, the programs, the certificates
// and the services that are running.
type demo struct {
	t    *testing.T
	root string
	// ingress is the CDS ingress spool, egress each side's egress spool.
	ingress string
	egress  map[string]string
	sim     string

	programs  map[string]judge.Program
	authority netkit.Authority
	servers   map[string]netkit.Identity // by the drop's route
	clients   map[string]netkit.Identity // by name
	drops     map[string]*drop

	done, shown int
}

// drop is a running receiver.
type drop struct {
	address string
	process *judge.Running
}

// prepare builds the programs, makes a synthetic configuration with transferctl
// and certificates for this run, and creates the directories. It is no step of
// the milestone.
func prepare(t *testing.T) *demo {
	t.Helper()
	root := t.TempDir()
	d := &demo{
		t: t, root: root, programs: map[string]judge.Program{},
		servers: map[string]netkit.Identity{}, clients: map[string]netkit.Identity{}, drops: map[string]*drop{},
	}
	d.note("Preparation: build the programs and make a synthetic configuration with new keys.")
	for _, name := range []string{"transferctl", "control", "source", "gateway", "receiver", "promotion"} {
		d.programs[name] = judge.Build(t, "./cmd/"+name)
	}
	d.sim = cdssim.Build(t, nil)

	d.ingress = d.mkdir("cds-ingress")
	d.egress = map[string]string{high: d.mkdir("cds-egress-high"), low: d.mkdir("cds-egress-low")}
	for _, route := range routes() {
		// SOURCE writes into a flow that exists; clapet-sim keeps what is there.
		d.mkdir("cds-ingress", flow(route))
	}
	for _, name := range []string{
		"work", "tls", "ingest", "control-state", "source-state", "gateway-high-state", "gateway-low-state",
		"drop-high-state", "drop-low-state", "outbox", "promotion-state", "stranger-state",
	} {
		d.mkdir(name)
	}

	for _, name := range []string{"deployment", "stranger"} {
		d.transferctl("dev", "init", "--out", d.path(name), "--max-package-size", sizeLimit).line()
	}
	d.transferctl("config", "check", "--appliance", d.record("source-01"),
		"--signing-key", d.seed("source-01", "manifest-signing"),
		"--policy", d.path("deployment", "source-policy.json")).line()
	for _, id := range []string{"control-01", "high-gateway-01", "low-gateway-01", "high-drop-01", "low-drop-01"} {
		d.transferctl("config", "check", "--appliance", d.record(id)).line()
	}
	d.certificates()
	return d
}

// certificates makes the CA, a server certificate for each drop that names it,
// and a client certificate for each identity that calls one.
func (d *demo) certificates() {
	d.authority = netkit.NewAuthority(d.t, "demonstration CA")
	d.write(d.path("tls", "ca.pem"), d.authority.PEM)
	d.servers[high] = d.authority.Server(d.t, netkit.Names(netkit.HighDropName))
	d.servers[low] = d.authority.Server(d.t, netkit.Names(netkit.LowDropName))
	for route, name := range map[string]string{high: "high-drop", low: "low-drop"} {
		d.keep(name, d.servers[route])
	}
	for _, name := range []string{
		"high-gateway", "low-gateway", "promotion", "high-management", "low-management",
	} {
		drop := netkit.HighDropName
		if strings.HasPrefix(name, "low-") {
			drop = netkit.LowDropName
		}
		d.clients[name] = d.authority.Client(d.t, name, netkit.ForDrop(d.t, drop))
		d.keep(name, d.clients[name])
	}
}

func (d *demo) keep(name string, identity netkit.Identity) {
	d.write(d.path("tls", name+".pem"), identity.PEM)
	d.write(d.path("tls", name+".key"), identity.KeyPEM)
}

func (d *demo) cert(name string) string { return d.path("tls", name+".pem") }
func (d *demo) key(name string) string  { return d.path("tls", name+".key") }

// startReceivers starts HIGH-DROP and LOW-DROP on loopback ports of the
// system's choosing.
func (d *demo) startReceivers() {
	for _, route := range []string{high, low} {
		side := strings.ToLower(route)
		id := side + "-drop-01"
		args := []string{
			"serve", "--appliance", d.record(id),
			"--signing-key", d.seed(id, "receipt-signing-"+side),
			"--state", d.path("drop-" + side + "-state"), "--listen", netkit.Loopback + ":0",
			"--tls-cert", d.cert(side + "-drop"), "--tls-key", d.key(side + "-drop"),
			"--client-ca", d.path("tls", "ca.pem"), "--gateway-cert", d.cert(side + "-gateway"),
			"--management-cert", d.cert(side + "-management"),
		}
		if route == high {
			args = append(args, "--promotion-cert", d.cert("promotion"))
		} else {
			args = append(args, "--promotion-outbox", d.path("outbox"))
		}
		process := d.programs["receiver"].Spawn(d.t, args...)
		line := process.Ready(d.t, route+"-DROP")
		address := d.text(line, "address")
		d.drops[route] = &drop{address: address, process: process}
		d.note("%s-DROP serves mutual TLS on %s.", route, address)
	}
}

// to are the flags of a client of the route's drop that shows the identity.
func (d *demo) to(route, identity string) []string {
	return []string{
		"--server-ca", d.path("tls", "ca.pem"), "--server-cert", d.cert(strings.ToLower(route) + "-drop"),
		"--client-cert", d.cert(identity), "--client-key", d.key(identity),
	}
}

func (d *demo) url(route string) string { return "https://" + d.drops[route].address }

// dropReceipts asks a drop for receipts as its management identity does.
func (d *demo) dropReceipts(route, target string) [][]byte {
	identity := d.clients[strings.ToLower(route)+"-management"]
	client := netkit.Client{
		Address: d.drops[route].address, Roots: d.authority, Server: d.servers[route], Identity: &identity,
	}
	response, err := client.Do(d.t, http.MethodGet, target, "", nil)
	if err != nil {
		d.t.Fatalf("ask %s-DROP for %s: %v", route, target, err)
	}
	if response.Status != http.StatusOK {
		d.t.Fatalf("%s-DROP answers %s", route, response.Describe())
	}
	var body struct {
		Receipts []string `json:"receipts"`
	}
	if err := json.Unmarshal(response.Body, &body); err != nil || body.Receipts == nil {
		d.t.Fatalf("%s-DROP answers %s: %v", route, response.Describe(), err)
	}
	var all [][]byte
	for _, text := range body.Receipts {
		envelope, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil {
			d.t.Fatalf("a receipt of %s-DROP is not base64: %v", route, err)
		}
		all = append(all, envelope)
	}
	d.note("GET %s from %s-DROP: %d receipt(s)", target, route, len(all))
	return all
}

// answer is what one run of a program said, and the demonstration's judgement
// of it.
type answer struct {
	d      *demo
	what   string
	result judge.Result
}

// ask runs a program once, under the common rules of docs/ACCEPTANCE.md section
// 2, and shows the command and its answer.
func (d *demo) ask(program string, args ...string) answer {
	d.t.Helper()
	result := d.programs[program].Run(d.t, args...)
	line, err := json.Marshal(result.Line)
	if err != nil {
		d.t.Fatalf("show the answer of %s: %v", program, err)
	}
	words := []string{program}
	for _, word := range args {
		words = append(words, d.short(word))
	}
	what := strings.Join(words, " ")
	d.t.Logf("$ %s\n    exit %d  %s", what, result.Status, line)
	return answer{d: d, what: what, result: result}
}

func (a answer) answers(status int, want map[string]any) {
	a.d.t.Helper()
	if err := a.result.Expect(status, want); err != nil {
		a.d.t.Fatalf("%s: %v\n%s", a.what, err, a.result.Stderr)
	}
}

func (a answer) accepts(want map[string]any) {
	a.d.t.Helper()
	a.answers(judge.Accepted, want)
}

func (a answer) refuses(code string) {
	a.d.t.Helper()
	a.answers(judge.Refused, map[string]any{"code": code})
}

// line requires the run to have been accepted and returns its answer.
func (a answer) line() map[string]any {
	a.d.t.Helper()
	if a.result.Status != judge.Accepted {
		a.d.t.Fatalf("%s: exit status %d with %v\n%s", a.what, a.result.Status, a.result.Line, a.result.Stderr)
	}
	return a.result.Line
}

func (d *demo) transferctl(args ...string) answer { return d.ask("transferctl", args...) }

func (d *demo) control(command string, flags ...string) answer {
	args := []string{
		command, "--appliance", d.record("control-01"), "--state", d.path("control-state"),
	}
	return d.ask("control", append(args, flags...)...)
}

func (d *demo) source(command string, flags ...string) answer {
	args := []string{command, "--appliance", d.record("source-01")}
	return d.ask("source", append(args, flags...)...)
}

func (d *demo) sourceStatus() answer {
	return d.source("status", "--state", d.path("source-state"), "--spool", d.ingress)
}

// gateway runs the route's gateway once, from its egress spool to its drop.
func (d *demo) gateway(route string) answer {
	side := strings.ToLower(route)
	return d.ask("gateway", append([]string{
		"run-once", "--appliance", d.record(side + "-gateway-01"), "--spool", d.egress[route],
		"--state", d.path("gateway-" + side + "-state"), "--receiver", d.url(route),
	}, d.to(route, side+"-gateway")...)...)
}

// promote runs promotion once, from LOW-DROP's outbox to HIGH-DROP.
func (d *demo) promote() answer {
	return d.ask("promotion", append([]string{
		"run-once", "--appliance", d.record("low-drop-01"),
		"--signing-key", d.seed("low-drop-01", "promotion-signing"), "--outbox", d.path("outbox"),
		"--state", d.path("promotion-state"), "--destination", "high-drop-01", "--mode", "AUTOMATIC",
		"--high-drop", d.url(high),
	}, d.to(high, "promotion")...)...)
}

// sync has CONTROL ask HIGH-DROP for its receipts.
func (d *demo) sync() answer {
	return d.control("sync", append([]string{"--high-drop", d.url(high)}, d.to(high, "high-management")...)...)
}

// strangersAuthorization is an authorization of a second CONTROL with the same
// name and keys of its own.
func (d *demo) strangersAuthorization() string {
	out := d.path("work", "stranger.auth")
	d.ask("control", "issue", "--appliance", d.path("stranger", "control-01.appliance"),
		"--signing-key", d.path("stranger", "control-01.authorization-signing.seed"),
		"--state", d.path("stranger-state"), "--route", high, "--valid-for", validity,
		"--provenance", d.path("work", "high.provenance.json"), "--out", out).line()
	return out
}

// controlKeys are the verification keys of CONTROL's own appliance record.
func (d *demo) controlKeys() wire.KeySet {
	config, err := appliance.Parse(d.read(d.record("control-01")))
	if err != nil {
		d.t.Fatalf("read CONTROL's record: %v", err)
	}
	var own []wire.TrustedKey
	for _, entry := range config.Keys {
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			d.t.Fatalf("CONTROL's key: %v", err)
		}
		own = append(own, wire.TrustedKey{ApplianceID: config.ApplianceID, Key: key})
	}
	keys, err := wire.NewKeySet(own)
	if err != nil {
		d.t.Fatalf("CONTROL's keys: %v", err)
	}
	return keys
}

// readSymbol reads the QR symbol of a label picture in software. Where the
// symbol stands is taken from the printer package's own drawing of the same
// record: the library's search for a symbol in a picture misses some good ones
// (docs/requests/T-020.md), so it is not used.
func (d *demo) readSymbol(picture string, envelope []byte) string {
	drawn, err := printer.Render(envelope, d.controlKeys())
	if err != nil {
		d.t.Fatalf("draw the label again: %v", err)
	}
	whole, err := png.Decode(bytes.NewReader(d.read(picture)))
	if err != nil {
		d.t.Fatalf("the label picture: %v", err)
	}
	area := drawn.SymbolArea()
	if !area.In(whole.Bounds()) || area.Empty() {
		d.t.Fatalf("the symbol's area %v is not in the picture %v", area, whole.Bounds())
	}
	part := image.NewGray(image.Rect(0, 0, area.Dx(), area.Dy()))
	draw.Draw(part, part.Bounds(), whole, area.Min, draw.Src)
	bitmap, err := gozxing.NewBinaryBitmapFromImage(part)
	if err != nil {
		d.t.Fatalf("the symbol: %v", err)
	}
	result, err := qrcode.NewQRCodeReader().Decode(bitmap,
		map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil {
		d.t.Fatalf("read the symbol: %v", err)
	}
	return result.GetText()
}

// finish stops the receivers as an operator would, and requires the whole
// demonstration to have been shown.
func (d *demo) finish() {
	for _, route := range routes() {
		d.drops[route].process.Terminate(d.t, route+"-DROP")
	}
	if d.done != steps || d.shown != rejections {
		d.t.Fatalf("%d steps and %d rejection cases were run, want %d and %d", d.done, d.shown, steps, rejections)
	}
	d.t.Logf("Demonstration complete: %d steps and %d rejection cases.", d.done, d.shown)
}

// step begins the next step of the milestone. A step out of order fails.
func (d *demo) step(number int, title string) {
	d.t.Helper()
	d.done++
	if number != d.done {
		d.t.Fatalf("step %d is run as step %d", number, d.done)
	}
	d.t.Logf("=== Step %d of %d: %s", number, steps, title)
}

func (d *demo) rejection(title string) {
	d.shown++
	d.t.Logf("=== Rejection case %d of %d: %s", d.shown, rejections, title)
}

func (d *demo) note(format string, args ...any) {
	d.t.Helper()
	d.t.Log(d.short(fmt.Sprintf(format, args...)))
}

// short writes the bench's directory as $DEMO.
func (d *demo) short(text string) string { return strings.ReplaceAll(text, d.root, "$DEMO") }

func (d *demo) path(parts ...string) string {
	return filepath.Join(append([]string{d.root}, parts...)...)
}

func (d *demo) record(id string) string { return d.path("deployment", id+".appliance") }

func (d *demo) seed(id, purpose string) string {
	return d.path("deployment", id+"."+purpose+".seed")
}

func (d *demo) mkdir(parts ...string) string {
	path := d.path(parts...)
	if err := os.MkdirAll(path, 0o700); err != nil {
		d.t.Fatalf("make a directory: %v", err)
	}
	return path
}

func (d *demo) read(path string) []byte {
	data, err := os.ReadFile(path) //nolint:gosec // A file of the bench.
	if err != nil {
		d.t.Fatalf("read: %v", err)
	}
	return data
}

func (d *demo) write(path string, data []byte) string {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		d.t.Fatalf("write: %v", err)
	}
	return path
}

// holds requires a regular file somewhere under dir to hold exactly data. It
// assumes nothing about how dir is laid out.
func (d *demo) holds(dir string, data []byte) {
	d.t.Helper()
	found := false
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		held, err := os.ReadFile(path) //nolint:gosec // A file of the bench.
		if err != nil {
			return err
		}
		found = found || bytes.Equal(held, data)
		return nil
	})
	if err != nil {
		d.t.Fatalf("look through %s: %v", d.short(dir), err)
	}
	if !found {
		d.t.Fatalf("%s: no file holds the %d bytes that must be kept there", d.short(dir), len(data))
	}
}

// absent requires that nothing is at path.
func (d *demo) absent(path string) {
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		d.t.Fatalf("%s: there must be nothing there (%v)", d.short(path), err)
	}
}

// text is a member of an answer that is a string and is not empty.
func (d *demo) text(line map[string]any, name string) string {
	value, ok := line[name].(string)
	if !ok || value == "" {
		d.t.Fatalf("the answer %v has no %s", line, name)
	}
	return value
}

// same requires the answer's members to be the strings given.
func (d *demo) same(line map[string]any, want map[string]string) {
	d.t.Helper()
	for name, value := range want {
		if got := d.text(line, name); got != value {
			d.t.Fatalf("%s is %q, want %q", name, got, value)
		}
	}
}
