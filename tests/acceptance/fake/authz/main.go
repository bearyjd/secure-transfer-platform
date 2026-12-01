// Command authz is the fake authorization check program: docs/ACCEPTANCE.md
// section 3, written for the acceptance tests' self-tests and nothing else. It
// is not the code under test and shares nothing with it.
//
// Run under its own name it keeps the contract. A self-test starts it through a
// link named "<anything>+<fault>", and then it breaks the contract in that one
// way, to show that the acceptance tests fail it. A fault named
// "<fault>@system-clock" is there only in a run without --now, and one named
// "<fault>@production" only in a run whose appliance file names the production
// environment, as a wrong program may check less where the tests look less.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// fault is how this run breaks the contract, empty for the correct fake, and
// only is the kind of run it is limited to, empty for every run.
var fault, only = func() (string, string) {
	_, name, _ := strings.Cut(filepath.Base(os.Args[0]), "+")
	name, kind, _ := strings.Cut(name, "@")
	return name, kind
}()

func faulty(name string) bool { return fault == name }

// restrict drops a fault that is not for a run of this kind.
func restrict(a arguments) {
	switch {
	case only == "":
	case only == "system-clock" && a.now == nil:
	case only == "production" && peekProduction(a.appliance):
	default:
		fault = ""
	}
}

const (
	accepted = 0
	failed   = 1
	usage    = 2
	refused  = 3

	configInvalid    = "CONFIG_INVALID"
	testClockRefused = "TEST_CLOCK_REFUSED"
	notYetValid      = "NOT_YET_VALID"
	expired          = "EXPIRED"
)

var plainDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

func main() { os.Exit(run(os.Args[1:])) }

type arguments struct {
	appliance, authorization string
	now                      *uint64
}

func parse(args []string) (arguments, bool) {
	var a arguments
	if len(args) < 1 || args[0] != "verify" || len(args)%2 != 1 {
		return a, false
	}
	seen := map[string]string{}
	for i := 1; i < len(args); i += 2 {
		if _, twice := seen[args[i]]; twice {
			return a, false
		}
		seen[args[i]] = args[i+1]
	}
	for name, value := range seen {
		switch name {
		case "--appliance":
			a.appliance = value
		case "--authorization":
			a.authorization = value
		case "--now":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || !plainDecimal.MatchString(value) || n > maxTime {
				return a, false
			}
			a.now = &n
		default:
			return a, false
		}
	}
	return a, a.appliance != "" && a.authorization != ""
}

// read reads at most one byte more than the limit.
func read(path string, limit int) (data []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // The fake reads the files it is given.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	most := int64(limit) + 1
	if faulty("no-size-limit") {
		most = 1 << 24
	}
	return io.ReadAll(io.LimitReader(f, most))
}

func run(args []string) int {
	a, ok := parse(args)
	if !ok {
		return usage
	}
	restrict(a)
	if faulty("refuses-everything") {
		return refuse(badSignature)
	}
	if faulty("requires-now") && a.now == nil {
		return usage
	}
	if faulty("racy") {
		race()
	}
	config, code := appliancePart(a.appliance)
	if code == configInvalid && faulty("config-fault") {
		return failed
	}
	production := config.environment == "production"
	if a.now != nil && (production || peekProduction(a.appliance)) && faulty("clock-before-config") {
		return refuse(testClockRefused)
	}
	if code != "" {
		return refuse(code)
	}
	if a.now != nil && production && !faulty("production-accepts-now") {
		return refuse(testClockRefused)
	}
	if a.now != nil && config.environment == "test" && faulty("test-refuses-now") {
		return refuse(testClockRefused)
	}
	return authorizationPart(a, config)
}

// appliancePart is step 1.
func appliancePart(path string) (appliance, string) {
	data, err := read(path, applianceLimit)
	if err != nil {
		return appliance{}, configInvalid
	}
	config, code := verifyAppliance(data)
	if code != "" {
		return appliance{}, configInvalid
	}
	if config.role != "SOURCE" && !faulty("no-role-check") {
		return config, configInvalid
	}
	kept := []entry{}
	for _, e := range config.trusted {
		if e.purpose == signing && smallOrder(e.public) && !faulty("no-small-order") {
			if faulty("drops-small-order-entry") {
				continue
			}
			return config, configInvalid
		}
		kept = append(kept, e)
	}
	config.trusted = kept
	return config, ""
}

// peekProduction reports whether a file that may not even be a valid record
// names the production environment; only a wrong fake looks.
func peekProduction(path string) bool {
	data, err := read(path, applianceLimit)
	return err == nil && strings.Contains(string(data), "production")
}

func trustedKeys(config appliance) []entry {
	var keys []entry
	for _, e := range config.trusted {
		if e.purpose == signing || faulty("any-purpose") {
			keys = append(keys, e)
		}
	}
	if faulty("own-keys") {
		for _, e := range config.keys {
			e.appliance = config.id
			keys = append(keys, e)
		}
	}
	return keys
}

// authorizationPart is steps 3 to 5.
func authorizationPart(a arguments, config appliance) int {
	data, err := read(a.authorization, authorizationLimit)
	if err != nil {
		return failed
	}
	if faulty("applies-package-limit") && uint64(len(data)) > config.maxPackageSize {
		return refuse(tooLarge)
	}
	var now uint64
	if a.now != nil && !faulty("ignores-now") {
		now = *a.now
	} else if !faulty("no-system-clock") {
		now = uint64(time.Now().Unix()) //nolint:gosec // The system clock is after 1970.
	}
	record, code := verifyAuthorization(data, trustedKeys(config))
	if faulty("time-before-signature") && code != "" {
		if loose, ok := looseTimes(data); ok {
			if timeCode := checkTime(now, loose); timeCode != "" {
				return refuse(timeCode)
			}
		}
	}
	if faulty("accepts-everything") {
		record.wholeMessage, code = data, ""
	}
	if code != "" {
		return refuse(code)
	}
	if code := checkTime(now, record); code != "" && !faulty("accepts-everything") {
		return refuse(code)
	}
	if faulty("refuses-low-route") && record.route == "LOW" {
		return refuse(badValue)
	}
	if faulty("remembers") && seenBefore(data) {
		return refuse("REPLAYED")
	}
	return accept(record)
}

// looseTimes reads the times out of an authorization without verifying it, as
// only a wrong fake does.
func looseTimes(data []byte) (authorization, bool) {
	v, code := decode(data, authorizationLimit)
	outer, ok := v.(tagged)
	if code != "" || !ok {
		return authorization{}, false
	}
	parts, ok := outer.content.([]any)
	if !ok || len(parts) != 4 {
		return authorization{}, false
	}
	payload, ok := parts[2].([]byte)
	if !ok {
		return authorization{}, false
	}
	a, code := payloadRecord(payload)
	return a, code == ""
}

func checkTime(now uint64, record authorization) string {
	issued, expires := record.issuedAt, record.expiresAt
	if faulty("32-bit-time") {
		now, issued, expires = now&0xffffffff, issued&0xffffffff, expires&0xffffffff
	}
	var early, late uint64
	if faulty("tolerates-skew") {
		early, late = 30, 30
	}
	if now+early < issued && !faulty("no-not-before") {
		return notYetValid
	}
	if faulty("inclusive-expiry") {
		if now > expires {
			return expired
		}
		return ""
	}
	if now >= expires+late {
		return expired
	}
	return ""
}

// seenBefore keeps what was accepted in a file beside the program.
func seenBefore(data []byte) bool {
	sum := sha256.Sum256(data)
	path := os.Args[0] + ".seen-" + hex.EncodeToString(sum[:])
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // A file beside the fake itself.
		return true
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil { //nolint:gosec // A file beside the fake itself.
		os.Exit(failed)
	}
	return false
}

func accept(record authorization) int {
	sum := sha256.Sum256(record.wholeMessage)
	if faulty("digest-of-payload") {
		sum = sha256.Sum256(record.payload)
	}
	id := hex.EncodeToString(record.transferID)
	if len(id) == 32 {
		id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	}
	if faulty("uppercase-id") {
		id = strings.ToUpper(id)
	}
	line := map[string]any{
		"result": "accepted", "transfer_id": id, "issuer": record.issuer, "route": record.route,
		"issued_at": record.issuedAt, "expires_at": record.expiresAt,
		"authorization_digest": hex.EncodeToString(sum[:]),
	}
	switch {
	case faulty("fixed-route"):
		line["route"] = "HIGH"
	case faulty("extra-member"):
		line["operator"] = "op-0042"
	case faulty("missing-member"):
		delete(line, "issuer")
	case faulty("swapped-times"):
		line["issued_at"], line["expires_at"] = record.expiresAt, record.issuedAt
	case faulty("float-time"):
		line["expires_at"] = json.Number(strconv.FormatUint(record.expiresAt, 10) + ".0")
	case faulty("time-as-text"):
		line["issued_at"] = strconv.FormatUint(record.issuedAt, 10)
	case faulty("writes-home"):
		home := os.Getenv("HOME")
		if err := os.WriteFile(filepath.Join(home, "cache"), nil, 0o600); err != nil { //nolint:gosec // This fault writes in HOME.
			return failed
		}
	case faulty("changes-input"):
		if err := changeInput(); err != nil {
			return failed
		}
	}
	status := answer(accepted, line)
	if faulty("two-lines") {
		fmt.Println("done")
	}
	return status
}

// changeInput appends to the authorization file it was given.
func changeInput() (err error) {
	i := slices.Index(os.Args, "--authorization")
	f, err := os.OpenFile(os.Args[i+1], os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // The fake changes the file it was given.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	_, err = f.Write([]byte{0})
	return err
}

func refuse(code string) int {
	if faulty("exit-0-refusals") {
		return answer(accepted, map[string]any{"code": code})
	}
	line := map[string]any{"code": code}
	if faulty("refusal-explains") {
		line["detail"] = "refused"
	}
	return answer(refused, line)
}

func answer(status int, line map[string]any) int {
	b, err := json.Marshal(line)
	if err != nil {
		return failed
	}
	if !faulty("no-newline") {
		b = append(b, '\n')
	}
	if _, err := os.Stdout.Write(b); err != nil {
		return failed
	}
	return status
}

// race writes one variable from two goroutines with nothing ordering them.
func race() {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	n = 2
	<-done
	if n == 0 {
		fmt.Fprintln(os.Stderr, "unreachable")
	}
}
