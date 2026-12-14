// Command cds is the fake CDS adapter check program: docs/ACCEPTANCE.md section
// 4, written for the acceptance tests' self-tests and nothing else. It is not
// the code under test and shares nothing with it.
//
// Run under its own name it keeps the contract. A self-test starts it through a
// link named "<anything>+<fault>", and then it breaks the contract in that one
// way, to show that the acceptance tests fail it.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// fault is how this run breaks the contract, empty for the correct fake.
var fault = func() string {
	_, name, _ := strings.Cut(filepath.Base(os.Args[0]), "+")
	return name
}()

func faulty(name string) bool { return fault == name }

const (
	accepted = 0
	failed   = 1
	usage    = 2
	refused  = 3

	ceiling = 67108864
)

var (
	plainDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	transferID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

func main() { os.Exit(run(os.Args[1:])) }

// flags reads "--name value" pairs, each name once and one of those allowed.
func flags(args []string, allowed ...string) (map[string]string, bool) {
	if len(args)%2 != 0 {
		return nil, false
	}
	found := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		name := args[i]
		if _, twice := found[name]; twice || !strings.HasPrefix(name, "--") {
			return nil, false
		}
		found[name] = args[i+1]
	}
	left := len(found)
	for _, name := range allowed {
		if _, ok := found[name]; ok {
			left--
		} else if name != "--max-package-size" {
			return nil, false
		}
	}
	return found, left == 0
}

func run(args []string) int {
	if len(args) == 0 {
		return usage
	}
	if faulty("refuses-everything") {
		return refuse("CONFIG_INVALID")
	}
	switch args[0] {
	case "submit":
		f, ok := flags(args[1:], "--spool", "--route", "--transfer-id", "--package", "--size", "--max-package-size")
		if !ok || !plainDecimal.MatchString(f["--size"]) {
			return usage
		}
		return submit(f)
	case "status":
		f, ok := flags(args[1:], "--spool", "--route", "--transfer-id")
		if !ok {
			return usage
		}
		return status(f)
	case "receive":
		f, ok := flags(args[1:], "--spool", "--dest", "--quarantine", "--max-package-size")
		if !ok {
			return usage
		}
		return receive(f)
	default:
		return usage
	}
}

// limit is the configured limit: --max-package-size and nothing else.
func limit(f map[string]string) (int64, bool) {
	value, given := f["--max-package-size"]
	if !given {
		if faulty("default-limit") {
			return ceiling, true
		}
		return 0, false
	}
	if faulty("builtin-limit") {
		return ceiling, true
	}
	if faulty("lenient-limit") {
		n, err := strconv.ParseInt(strings.TrimSpace(value), 0, 64)
		if err != nil {
			return ceiling, true
		}
		return n, true
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || !plainDecimal.MatchString(value) || n < 1 {
		return 0, false
	}
	if n > ceiling && !faulty("limit-over-ceiling") {
		return 0, false
	}
	return n, true
}

func refuse(code string) int { return answer(refused, map[string]any{"code": code}) }

func answer(status int, line map[string]any) int {
	b, err := json.Marshal(line)
	if err != nil {
		return failed
	}
	if _, err := os.Stdout.Write(append(b, '\n')); err != nil {
		return failed
	}
	return status
}
