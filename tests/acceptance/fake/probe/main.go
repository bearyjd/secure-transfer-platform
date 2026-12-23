// Command probe is a fake program for the judge's own tests. Its first argument
// says how it behaves, mostly badly.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		return 2
	}
	mode, rest := args[0], args[1:]
	switch mode {
	case "answer": // answer STATUS TEXT: the text exactly, then the status
		if len(rest) != 2 {
			return 2
		}
		status, err := strconv.Atoi(rest[0])
		if err != nil {
			return 2
		}
		if _, err := os.Stdout.WriteString(rest[1]); err != nil {
			return 1
		}
		return status
	case "long": // long N: one line of exactly N bytes
		n, err := strconv.Atoi(rest[0])
		if err != nil {
			return 2
		}
		const around = len(`{"a":""}` + "\n")
		return say(0, `{"a":"`+strings.Repeat("x", n-around)+`"}`+"\n")
	case "kill":
		if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
			return 1
		}
		wait()
		return 1
	case "panic":
		panic("probe")
	case "race": // race STATUS: a data race, then an answer
		status, err := strconv.Atoi(rest[0])
		if err != nil {
			return 2
		}
		race()
		return say(status, `{"code":"RACED"}`+"\n")
	case "report": // report: the race detector's words, in two writes
		for _, part := range []string{"noise\nWARNING: DA", "TA RACE\nnoise\n"} {
			if _, err := os.Stderr.WriteString(part); err != nil {
				return 1
			}
		}
		return say(0, "{}\n")
	case "chatter": // chatter N: much on standard error, then an answer
		n, err := strconv.Atoi(rest[0])
		if err != nil {
			return 2
		}
		if _, err := os.Stderr.WriteString("begin " + strings.Repeat("e", n) + " end\n"); err != nil {
			return 1
		}
		return say(0, "{}\n")
	case "hang":
		wait()
		return 1
	case "write": // write cwd|home|tmp: an answer after writing a file there
		dir := "."
		switch rest[0] {
		case "home":
			dir = os.Getenv("HOME")
		case "tmp":
			dir = os.Getenv("TMPDIR")
		}
		if err := os.WriteFile(filepath.Join(dir, "left-behind"), []byte("x"), 0o600); err != nil { //nolint:gosec // The probe writes there on purpose.
			return 1
		}
		return say(0, "{}\n")
	case "remove-cwd":
		dir, err := os.Getwd()
		if err != nil {
			return 1
		}
		if err := os.Remove(dir); err != nil {
			return 1
		}
		return say(0, "{}\n")
	case "child": // child held|detached|waited
		return child(rest[0])
	case "describe": // describe: what the program was given
		return describe(rest)
	case "tell": // tell stdout|stderr FILE MODE...: the file's text there, then as MODE says
		text, err := os.ReadFile(rest[1]) //nolint:gosec // The file the test names.
		if err != nil {
			return 1
		}
		stream := map[string]*os.File{"stdout": os.Stdout, "stderr": os.Stderr}[rest[0]]
		if _, err := stream.Write(text); err != nil {
			return 1
		}
		return run(rest[2:])
	case "serve": // serve HOW: a service that says it is ready
		return serve(rest[0])
	case "crash": // crash HOW: a run that kills itself, or does not
		return crash(rest[0])
	default:
		return 2
	}
}

func say(status int, line string) int {
	if _, err := os.Stdout.WriteString(line); err != nil {
		return 1
	}
	return status
}

// wait blocks until a signal that is never sent.
func wait() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGUSR1)
	<-c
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
		fmt.Println("unreachable")
	}
}

// child starts another copy of the probe and, unless asked to wait for it,
// exits while it runs.
func child(how string) int {
	self, err := os.Executable()
	if err != nil {
		return 1
	}
	arg := "hang"
	if how == "waited" {
		arg = "answer"
	}
	cmd := exec.CommandContext(context.Background(), self, arg) //nolint:gosec // The probe starts itself.
	if how == "waited" {
		cmd.Args = append(cmd.Args, "0", "")
	}
	if how == "held" {
		cmd.Stdout = os.Stdout
	}
	if err := cmd.Start(); err != nil {
		return 1
	}
	if how == "waited" {
		if err := cmd.Wait(); err != nil {
			return 1
		}
	}
	return say(0, "{}\n")
}

// describe answers with the environment, arguments, standard input and the
// state of the directories it runs with.
func describe(rest []string) int {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		return 1
	}
	entries := 0
	var seen []string
	for _, dir := range []string{cwd, os.Getenv("HOME"), os.Getenv("TMPDIR")} {
		list, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) || !filepath.IsAbs(dir) {
			return 1
		}
		if err != nil {
			return 1
		}
		entries += len(list)
		seen = append(seen, dir)
	}
	group := 0
	if syscall.Getpgrp() == os.Getpid() {
		group = 1
	}
	line, err := json.Marshal(map[string]any{
		"args": append([]string{}, rest...), "env": os.Environ(), "stdin": len(input),
		"entries": entries, "directories": seen, "leader": group,
	})
	if err != nil {
		return 1
	}
	return say(0, string(line)+"\n")
}

// serve says it is ready and ends when it is told to, rightly or in the way
// named.
func serve(how string) int {
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	ready := `{"ready":true,"address":"x"}` + "\n"
	switch how {
	case "exit":
		return say(3, `{"code":"CONFIG_INVALID"}`+"\n")
	case "nothing":
		return 3
	case "silent":
		wait()
	case "false":
		ready = `{"ready":false}` + "\n"
	case "string":
		ready = `{"ready":"true"}` + "\n"
	case "nested":
		ready = `{"a":{"ready":true}}` + "\n"
	case "extra-member":
		ready = `{ "address" : "x" , "ready" : true , "more" : 1 }` + "\n"
	case "two-lines":
		ready += "{}\n"
	case "racy":
		race()
	}
	if status := say(0, ready); status != 0 {
		return status
	}
	if how == "ends" {
		return 0
	}
	if how == "child" {
		if status := child("detached"); status != 0 {
			return status
		}
	}
	<-term
	switch how {
	case "more":
		return say(0, "{}\n")
	case "status":
		return 1
	case "deaf":
		wait()
	case "writes":
		if err := os.WriteFile("left-behind", []byte("x"), 0o600); err != nil {
			return 1
		}
	}
	return 0
}

// crash ends the run as a crash point does, or in the way named.
func crash(how string) int {
	switch how {
	case "answers":
		return say(0, "{}\n")
	case "exits":
		return 137
	case "speaks":
		if status := say(0, "{}\n"); status != 0 {
			return status
		}
	case "writes":
		if err := os.WriteFile("left-behind", []byte("x"), 0o600); err != nil {
			return 1
		}
	case "terminates":
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			return 1
		}
		wait()
	case "racy":
		race()
	case "hangs":
		wait()
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
		return 1
	}
	wait()
	return 1
}
