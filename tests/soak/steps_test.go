package soak

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// unexplained marks a program that answered other than the contract says it
// must at this point of a round. The audit that follows shows what that cost.
const unexplained = ledger.Unexpected

// answer is what one run of a program said.
type answer struct {
	// ok is false when the run broke a common rule; that is a finding already.
	ok     bool
	status int
	line   map[string]any
	stderr string
}

func (a answer) text(name string) string {
	value, _ := a.line[name].(string)
	return value
}

func (a answer) code() string { return a.text("code") }

// names are the values of one member in a list of the line, such as the
// transfer ids under "pending".
func (a answer) names(list, member string) []string {
	elements, _ := a.line[list].([]any)
	var all []string
	for _, e := range elements {
		object, _ := e.(map[string]any)
		value, _ := object[member].(string)
		all = append(all, value)
	}
	return all
}

func (a answer) lists(list, member, value string) bool {
	return slices.Contains(a.names(list, member), value)
}

// ask runs a program once under the common rules of docs/ACCEPTANCE.md section
// 2. A run that breaks one, by a data race, a crash or a status that is no
// answer, is a finding.
func (w *world) ask(program string, args ...string) answer {
	result, err := w.programs[program].Invoke(w.t.Context(), args...)
	if err != nil {
		w.found(unexplained, "", "%s %s broke a common rule: %v", program, args[0], w.short(err.Error()))
		return answer{}
	}
	return answer{ok: true, status: result.Status, line: result.Line, stderr: result.Stderr}
}

// accepted requires the run to have ended with the status.
func (w *world) accepted(a answer, id, what string) bool {
	if !a.ok {
		return false
	}
	if a.status != judge.Accepted {
		w.found(unexplained, id, "%s: refused %v, want accepted: %s", what, a.line, w.short(a.stderr))
		return false
	}
	return true
}

// refused requires the run to have been refused with the code.
func (w *world) refused(a answer, id, code, what string) {
	if a.ok && (a.status != judge.Refused || a.code() != code) {
		w.found(unexplained, id, "%s: exit status %d with %v, want %s", what, a.status, a.line, code)
	}
}

// short writes the world's directory as $WORLD, so that the report names no
// directory of the machine.
func (w *world) short(text string) string { return strings.ReplaceAll(text, w.root, "$WORLD") }

// crash runs a program that must end itself with SIGKILL at its crash point.
func (w *world) crash(id, program string, args ...string) {
	verdict := judge.Record(w.t, func(tb testing.TB) {
		w.programs[program].Crashed(tb, program+" at its crash point", args...)
	})
	if verdict.Failed {
		w.found(unexplained, id, "%s did not die at its crash point: %s", program, w.short(verdict.Text()))
		return
	}
	w.struck = append(w.struck, program)
}

// transfer is one synthetic transfer of a world.
type transfer struct {
	*ledger.Transfer
	// authorization is the file CONTROL wrote, issued the time in it, and item
	// the synthetic file in the ingest directory.
	authorization string
	issued        int64
	item          string
}

func (x *transfer) name() string { return x.ID + ".pkg" }

// at is a --now, or nothing where the time is 0.
func at(seconds int64) []string {
	if seconds == 0 {
		return nil
	}
	return []string{"--now", strconv.FormatInt(seconds, 10)}
}

// issueArgs are the arguments of CONTROL's issue, writing to out.
func (w *world) issueArgs(route, out string, issued int64) []string {
	return append([]string{
		"issue", "--appliance", w.record("control-01"), "--state", w.path("control-state"),
		"--signing-key", w.seed("control-01", "authorization-signing"), "--route", route,
		"--valid-for", strconv.Itoa(validity), "--provenance", w.provenance(route), "--out", out,
	}, at(issued)...)
}

// enter makes the ledger's record and the synthetic file of an authorization
// CONTROL accepted.
func (w *world) enter(a answer, route, out string, issued int64) *transfer {
	w.t.Helper()
	if !w.accepted(a, "", "CONTROL issue") {
		return nil
	}
	record, err := w.book.Expect(ledger.Transfer{
		ID: a.text("transfer_id"), Route: route, Authorization: a.text("authorization_digest"),
		Fate: ledger.Collected, Attempts: ledger.Exactly(1),
	})
	if err != nil {
		w.found(ledger.Duplicated, a.text("transfer_id"), "CONTROL issued %v: %v", a.line, err)
		return nil
	}
	x := &transfer{Transfer: record, authorization: out, issued: issued, item: record.ID + ".bin"}
	content := make([]byte, contentSize)
	for i := range content {
		content[i] = byte(w.rng.Uint32() & 0xff)
	}
	final := w.path("ingest", x.item)
	w.rename(w.write(final+".tmp", content), final)
	w.introduced = append(w.introduced, x)
	return x
}

func (w *world) outFile() string {
	w.serial++
	return w.path("work", "authorization-"+strconv.Itoa(w.serial))
}

// issueAt has CONTROL issue an authorization for the route at the time given and
// puts a new synthetic file beside it. It returns nil, with a finding, if
// CONTROL did not.
func (w *world) issueAt(route string, issued int64) *transfer {
	out := w.outFile()
	return w.enter(w.ask("control", w.issueArgs(route, out, issued)...), route, out, issued)
}

func (w *world) issue(route string) *transfer { return w.issueAt(route, now()) }

func (w *world) sendArgs(x *transfer, more ...string) []string {
	return append([]string{
		"send", "--appliance", w.record("source-01"),
		"--signing-key", w.seed("source-01", "manifest-signing"), "--policy", w.path("work", "policy.json"),
		"--authorization", x.authorization, "--ingest", w.path("ingest"), "--item", x.item,
		"--state", w.path("source-state"), "--spool", w.ingress,
	}, more...)
}

func (w *world) retryArgs(x *transfer, more ...string) []string {
	return append([]string{
		"retry", "--appliance", w.record("source-01"), "--policy", w.path("work", "policy.json"),
		"--authorization", x.authorization, "--state", w.path("source-state"), "--spool", w.ingress,
	}, more...)
}

// pend records what an accepted run of SOURCE says it wrote.
func (w *world) pend(a answer, x *transfer, what string) bool {
	if !w.accepted(a, x.ID, what) {
		return false
	}
	if a.text("flow") != flow(x.Route) || a.text("route") != x.Route {
		w.found(ledger.WrongRoute, x.ID, "%s wrote a %s transfer into %v", what, x.Route, a.line)
		return false
	}
	switch digest := a.text("package_digest"); {
	case x.Package == "":
		x.Package = digest
	case x.Package != digest:
		w.found(ledger.Mismatch, x.ID, "%s wrote another package than before", what)
	}
	return true
}

// send is SOURCE's undisturbed send.
func (w *world) send(x *transfer) bool {
	return w.pend(w.ask("source", w.sendArgs(x)...), x, "SOURCE send")
}

// retry is SOURCE's authorized retry, which counts one more attempt.
func (w *world) retry(x *transfer) bool {
	return w.pend(w.ask("source", w.retryArgs(x)...), x, "SOURCE retry")
}

// attempted sets the number of attempts SOURCE must have recorded.
func attempted(x *transfer, n int) { x.Attempts = ledger.Exactly(n) }

// sourceStatus is SOURCE's state of one transfer, empty if it has none.
func (w *world) sourceStatus(x *transfer) string {
	a := w.ask("source", "status", "--appliance", w.record("source-01"),
		"--state", w.path("source-state"), "--spool", w.ingress)
	if !w.accepted(a, x.ID, "SOURCE status") {
		return ""
	}
	ids, states := a.names("transfers", "transfer_id"), a.names("transfers", "state")
	if i := slices.Index(ids, x.ID); i >= 0 {
		return states[i]
	}
	return ""
}

func (w *world) startCDSWith(binary string, extra ...string) {
	w.cds = cdssim.Start(w.t, binary, w.ingress, w.egress[high], w.egress[low], extra...)
}

func (w *world) startCDS() { w.startCDSWith(w.sim) }

// stopCDS kills clapet-sim's whole process group: whatever it was doing, it
// stops there.
func (w *world) stopCDS() {
	if w.cds == nil {
		return
	}
	cds := w.cds
	w.cds = nil
	cds.Stop(w.t)
}

// await waits for a path to appear, under the judge's deadline, and records a
// finding if it does not.
func (w *world) await(id, path, what string) bool {
	verdict := judge.Record(w.t, func(tb testing.TB) { judge.WaitFor(tb, path, what) })
	if verdict.Failed {
		w.found(ledger.Lost, id, "%s never happened: %s", what, w.short(verdict.Text()))
	}
	return !verdict.Failed
}

// release waits for clapet-sim to put the package into its route's egress
// spool.
func (w *world) release(x *transfer) bool {
	return w.await(x.ID, filepath.Join(w.egress[x.Route], x.name()), "the CDS releasing the package")
}

// sent issues a transfer of the route, sends it and waits for its release.
func (w *world) sent(route string) *transfer {
	x := w.issue(route)
	if x == nil || !w.send(x) || !w.release(x) {
		return nil
	}
	return x
}

// swallow plays a CDS that takes the pending package and loses it: the file
// goes to sent/ and nothing comes out. The simulator is not running meanwhile.
// The platform is not told: SOURCE can only ever say CDS_SUBMITTED.
func (w *world) swallow(x *transfer) bool {
	w.stopCDS()
	defer w.startCDS()
	if !w.send(x) {
		return false
	}
	dir := filepath.Join(w.ingress, flow(x.Route))
	w.rename(filepath.Join(dir, x.name()), filepath.Join(dir, "sent", x.name()))
	return true
}

// dropOptions say how a receiver is started.
type dropOptions struct {
	// now is the receiver's --now, 0 for the machine's clock.
	now int64
	// limit, when set, is the longest file the receiver may write.
	limit *uint64
}

// limited puts the limit command in front of a program.
func (w *world) limited(program judge.Program, limit uint64, args []string) (judge.Program, []string) {
	return w.programs["limit"], append(slices.Clone(args),
		"--soak-limit", strconv.FormatUint(limit, 10), "--soak-exec", program.Path)
}

// startDrop starts a receiver on a loopback port of the system's choosing. One
// that does not come up, over a state it cannot read for example, is a finding:
// the round goes on without it, and its audit shows what that cost.
func (w *world) startDrop(route string, o dropOptions) {
	side := strings.ToLower(route)
	id := side + "-drop-01"
	args := []string{
		"serve", "--appliance", w.record(id),
		"--signing-key", w.seed(id, "receipt-signing-"+side),
		"--state", w.path("drop-" + side + "-state"), "--listen", netkit.Loopback + ":0",
		"--tls-cert", w.cert(side + "-drop"), "--tls-key", w.key(side + "-drop"),
		"--client-ca", w.path("tls", "ca.pem"), "--gateway-cert", w.cert(side + "-gateway"),
		"--management-cert", w.cert(side + "-management"),
	}
	if route == high {
		args = append(args, "--promotion-cert", w.cert("promotion"))
	} else {
		args = append(args, "--promotion-outbox", w.path("outbox"))
	}
	args = append(args, at(o.now)...)
	program := w.programs["receiver"]
	if o.limit != nil {
		program, args = w.limited(program, *o.limit, args)
	}
	process := program.Spawn(w.t, args...)
	var line map[string]any
	verdict := judge.Record(w.t, func(tb testing.TB) { line = process.Ready(tb, route+"-DROP") })
	if verdict.Failed {
		w.found(unexplained, "", "%s-DROP did not start: %s", route, w.short(verdict.Text()))
		return
	}
	address, _ := line["address"].(string)
	w.drops[route] = &drop{address: address, process: process}
}

// address is where the route's drop listens, or an address nobody answers at
// while it is not running.
func (w *world) address(route string) string {
	if d := w.drops[route]; d != nil {
		return d.address
	}
	return strings.TrimPrefix(netkit.RefusedURL(w.t), "https://")
}

// killDrop kills a receiver with SIGKILL, and reports whether it was running
// and died by that.
func (w *world) killDrop(route string) bool {
	d := w.drops[route]
	if d == nil {
		return false
	}
	delete(w.drops, route)
	verdict := judge.Record(w.t, func(tb testing.TB) { d.process.Kill(tb, route+"-DROP") })
	if verdict.Failed {
		w.found(unexplained, "", "%s-DROP had ended by itself: %s", route, w.short(verdict.Text()))
	}
	return !verdict.Failed
}

// strikeDrop kills a receiver as the round's fault, unlike a restart that mends
// one or changes its clock.
func (w *world) strikeDrop(route string) {
	if w.killDrop(route) {
		w.struck = append(w.struck, route+"-DROP")
	}
}

// strikeCDS kills clapet-sim as the round's fault.
func (w *world) strikeCDS() {
	if w.cds != nil {
		w.stopCDS()
		w.struck = append(w.struck, "clapet-sim")
	}
}

// stopDrop ends a receiver as an operator would.
func (w *world) stopDrop(route string) {
	d := w.drops[route]
	if d == nil {
		return
	}
	delete(w.drops, route)
	verdict := judge.Record(w.t, func(tb testing.TB) { d.process.Terminate(tb, route+"-DROP") })
	if verdict.Failed {
		w.found(unexplained, "", "%s-DROP did not stop cleanly: %s", route, w.short(verdict.Text()))
	}
}

// restartDrop kills a receiver and starts it again.
func (w *world) restartDrop(route string, o dropOptions) {
	w.killDrop(route)
	w.startDrop(route, o)
}

func (w *world) url(route string) string { return "https://" + w.address(route) }

// to are the flags of a client of the route's drop that shows the identity.
func (w *world) to(route, identity string) []string {
	return []string{
		"--server-ca", w.path("tls", "ca.pem"), "--server-cert", w.cert(strings.ToLower(route) + "-drop"),
		"--client-cert", w.cert(identity), "--client-key", w.key(identity),
	}
}

// gatewayArgs are one run of the route's gateway to the receiver at url.
func (w *world) gatewayArgs(route, url string, more ...string) []string {
	side := strings.ToLower(route)
	args := append([]string{
		"run-once", "--appliance", w.record(side + "-gateway-01"), "--spool", w.egress[route],
		"--state", w.path("gateway-" + side + "-state"), "--receiver", url,
	}, w.to(route, side+"-gateway")...)
	return append(args, more...)
}

func (w *world) gateway(route string) answer {
	return w.ask("gateway", w.gatewayArgs(route, w.url(route))...)
}

// promotionArgs are one run of promotion to the HIGH-DROP at url.
func (w *world) promotionArgs(url string, more ...string) []string {
	args := append([]string{
		"run-once", "--appliance", w.record("low-drop-01"),
		"--signing-key", w.seed("low-drop-01", "promotion-signing"), "--outbox", w.path("outbox"),
		"--state", w.path("promotion-state"), "--destination", "high-drop-01", "--mode", "AUTOMATIC",
		"--high-drop", url,
	}, w.to(high, "promotion")...)
	return append(args, more...)
}

func (w *world) promote() answer { return w.ask("promotion", w.promotionArgs(w.url(high))...) }

// syncArgs are one run of CONTROL's sync with the HIGH-DROP at url.
func (w *world) syncArgs(url string, more ...string) []string {
	args := append([]string{
		"sync", "--appliance", w.record("control-01"), "--state", w.path("control-state"), "--high-drop", url,
	}, w.to(high, "high-management")...)
	return append(args, more...)
}

func (w *world) sync() answer { return w.ask("control", w.syncArgs(w.url(high))...) }

// acknowledged requires a gateway or promotion run to have had x acknowledged.
func (w *world) acknowledged(a answer, x *transfer, what string) {
	if a.ok && !a.lists("acknowledged", "transfer_id", x.ID) {
		w.found(unexplained, x.ID, "%s did not have it acknowledged: %v", what, a.line)
	}
}

// pending requires a gateway or promotion run to have left x queued, with the
// code.
func (w *world) pending(a answer, x *transfer, code, what string) {
	if !a.ok {
		return
	}
	i := slices.Index(a.names("pending", "transfer_id"), x.ID)
	if a.status != judge.Accepted || i < 0 || a.names("pending", "code")[i] != code {
		w.found(unexplained, x.ID, "%s: %v, want it pending with %s", what, a.line, code)
	}
}

// drain runs every stage once, as a deployment does when nothing is wrong: both
// gateways, promotion and CONTROL's sync. Every package the round expects to
// have been released is in its spool already, so one pass is enough; a stage
// that does not finish its work in it is a finding.
func (w *world) drain() {
	for _, route := range routes() {
		a := w.gateway(route)
		if w.accepted(a, "", "the "+route+" gateway after the faults") && len(a.names("pending", "transfer_id")) != 0 {
			w.found(unexplained, "", "the %s gateway still has uploads pending: %v", route, a.line)
		}
	}
	a := w.promote()
	if w.accepted(a, "", "promotion after the faults") && len(a.names("pending", "transfer_id")) != 0 {
		w.found(unexplained, "", "promotion still has bundles pending: %v", a.line)
	}
	w.accepted(w.sync(), "", "CONTROL sync after the faults")
}

// exitFault is the status a program of the platform ends with when it cannot do
// its work (docs/ACCEPTANCE.md section 2.3).
const exitFault = 1

// raw is a run whose end no common rule fixes: one the disk faults disturb.
type raw struct {
	// status is the exit status, -1 for death by a signal.
	status int
	stdout string
	stderr string
}

// disturbed runs a program once and returns however it ended. A data race, a
// panic, a run that does not end and one that cannot be started are findings:
// a full disk excuses none of them.
func (w *world) disturbed(id, name string, program judge.Program, args []string) (raw, bool) {
	scratch := w.mkdir("scratch")
	ctx, cancel := context.WithTimeout(context.Background(), judge.RunDeadline)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, program.Path, args...) //nolint:gosec // Running the programs under test is this suite's purpose.
	cmd.Dir = scratch
	cmd.Env = []string{"HOME=" + scratch, "TMPDIR=" + scratch, "GORACE=" + judge.RaceSettings}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		w.found(unexplained, id, "%s could not be run: %v", name, w.short(err.Error()))
		return raw{}, false
	}
	r := raw{status: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
	w.t.Logf("%s with its disk kept from it ended with %d: %s%s", name, r.status,
		w.short(r.stdout), w.short(r.stderr))
	switch {
	case ctx.Err() != nil:
		w.found(unexplained, id, "%s had not ended after %s", name, judge.RunDeadline)
	case strings.Contains(r.stderr, "WARNING: DATA RACE"):
		w.found(unexplained, id, "%s: the race detector reported a data race", name)
	case strings.Contains(r.stderr, "panic:") || strings.Contains(r.stderr, "fatal error:"):
		w.found(unexplained, id, "%s panicked: %s", name, w.short(r.stderr))
	case r.status != judge.Accepted && r.status != exitFault && r.status != judge.Refused:
		w.found(unexplained, id, "%s ended with status %d: %s", name, r.status, w.short(r.stderr))
	default:
		return r, true
	}
	return r, false
}
