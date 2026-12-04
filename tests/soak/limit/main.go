// Command limit runs a program that may make no file longer than a given number
// of bytes, for the soak suite's stand-in for a full disk:
//
//	limit [<argument>...] --soak-limit <bytes> --soak-exec <program>
//
// It sets the process's file size limit, has the signal that goes with it
// ignored, and becomes the program, with the arguments before its own two
// flags. A write past the limit then fails with an error, as a write to a full
// disk does; the error is "file too large", not "no space left on device".
package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

const (
	limitFlag = "--soak-limit"
	execFlag  = "--soak-exec"
)

func main() {
	err := run(os.Args[1:])
	// run returns only when the program could not take this process over.
	if _, printErr := fmt.Fprintln(os.Stderr, "limit:", err); printErr != nil {
		os.Exit(125)
	}
	os.Exit(125)
}

// split takes this command's own two flags off the end of its arguments.
func split(args []string) (rest []string, limit uint64, program string, err error) {
	n := len(args) - 4
	if n < 0 || args[n] != limitFlag || args[n+2] != execFlag || args[n+3] == "" {
		return nil, 0, "", errors.New("the arguments must end with " + limitFlag + " <bytes> " + execFlag + " <program>")
	}
	limit, err = strconv.ParseUint(args[n+1], 10, 63)
	if err != nil {
		return nil, 0, "", fmt.Errorf("the limit: %w", err)
	}
	return args[:n], limit, args[n+3], nil
}

func run(args []string) error {
	rest, limit, program, err := split(args)
	if err != nil {
		return err
	}
	signal.Ignore(syscall.SIGXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		return fmt.Errorf("set the file size limit: %w", err)
	}
	argv := append([]string{program}, rest...)
	if err := syscall.Exec(program, argv, os.Environ()); err != nil { //nolint:gosec // Running the program it is given is this command's purpose.
		return fmt.Errorf("run %s: %w", program, err)
	}
	return nil
}
