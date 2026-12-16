// Command certs makes the development certificates and pins of a topology
// file, one bundle for each host (docs/MULTIHOST.md sections 5 and 6,
// PROVISIONAL), and checks a bundle against the topology. For synthetic data
// only; how production keys are made is D-19, which is open.
//
// Run from the repository's root:
//
//	go run ./deploy/hosts/certs make  --topology FILE --out DIR
//	    [--high-drop-address A --low-drop-address A]
//	go run ./deploy/hosts/certs check --topology FILE --host NAME --dir DIR/NAME
//
// The two addresses are given exactly when the file has no drops member: they
// are those of the drops' own networks.
//
// openssl makes the keys and certificates, in the pinned base image with no
// network, as appliance.py does. This program calls no cryptography of its own:
// it has internal/crypto/mtls load what was made and internal/crypto digest it.
// The topology is read by deploy/hosts/topology.py, so that there is one
// loader.
//
// Exit status: 0, or 2 for anything refused or failed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
)

// runner runs a program with stdin as its input and returns its output.
type runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// maxFileBytes bounds every file that is read.
const maxFileBytes = 65536

func execute(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...) //nolint:gosec // The programs are those this command's caller names.
	command.Stdin = bytes.NewReader(stdin)
	var out, problems bytes.Buffer
	command.Stdout, command.Stderr = &out, &problems
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, err, tail(problems.Bytes()))
	}
	return out.Bytes(), nil
}

// tail returns the end of a program's messages.
func tail(messages []byte) []byte {
	const most = 2000
	return messages[max(0, len(messages)-most):]
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	status := run(ctx, os.Args[1:], execute, os.Stdout, os.Stderr)
	stop()
	os.Exit(status)
}

// options are the flags of both commands.
type options struct {
	topology, loader                string
	out, containerfile, engine      string
	highDropAddress, lowDropAddress string
	host, dir                       string
}

func run(ctx context.Context, args []string, runProgram runner, stdout, stderr io.Writer) int {
	if err := command(ctx, args, runProgram, stdout, stderr); err != nil {
		_, _ = fmt.Fprintf(stderr, "certs: %v\n", err)
		return 2
	}
	return 0
}

func command(ctx context.Context, args []string, runProgram runner, stdout, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "make" && args[0] != "check") {
		return errors.New("the command is make or check")
	}
	var o options
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&o.topology, "topology", "", "the topology file")
	flags.StringVar(&o.loader, "loader", "deploy/hosts/topology.py", "the topology loader")
	if args[0] == "make" {
		flags.StringVar(&o.out, "out", "", "the directory to make, which must not be there")
		flags.StringVar(&o.containerfile, "containerfile", "deploy/podman/Containerfile", "names the image with openssl")
		flags.StringVar(&o.engine, "engine", "podman", "the container engine")
		flags.StringVar(&o.highDropAddress, "high-drop-address", "", "HIGH-DROP's address, for a file with no drops")
		flags.StringVar(&o.lowDropAddress, "low-drop-address", "", "LOW-DROP's address, for a file with no drops")
	} else {
		flags.StringVar(&o.host, "host", "", "the host whose bundle it is")
		flags.StringVar(&o.dir, "dir", "", "the bundle")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("flags: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("arguments that are no flags")
	}
	data, err := readFile(o.topology)
	if err != nil {
		return fmt.Errorf("topology: %w", err)
	}
	p, err := loadPlan(ctx, runProgram, o.loader, data)
	if err != nil {
		return err
	}
	if args[0] == "make" {
		return makeBundles(ctx, o, runProgram, p, data, stdout)
	}
	return checkBundle(ctx, runProgram, o, p, stdout)
}

// readFile reads a regular file of at most maxFileBytes.
func readFile(path string) ([]byte, error) {
	found, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if !found.Mode().IsRegular() || found.Size() > maxFileBytes {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, maxFileBytes)
	}
	data, err := os.ReadFile(path) //nolint:gosec // The files are those this command's caller names.
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return data, nil
}

// plan is what topology.py says of a topology file.
type plan struct {
	Name   string `json:"name"`
	Digest string `json:"topology_sha256"`
	Hosts  []struct {
		Name        string   `json:"name"`
		Directories []string `json:"directories"`
	} `json:"hosts"`
	Drops map[string]struct {
		Peer struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"peer"`
	} `json:"drops"`
}

// loadPlan has the loader judge the very bytes that are then copied and
// digested here.
func loadPlan(ctx context.Context, runProgram runner, loader string, data []byte) (plan, error) {
	var p plan
	out, err := runProgram(ctx, data, "python3", "-I", "-B", loader, "-")
	if err != nil {
		return p, fmt.Errorf("topology is refused: %w", err)
	}
	if err := json.Unmarshal(out, &p); err != nil {
		return p, fmt.Errorf("the loader's answer: %w", err)
	}
	digest, err := digestOf(data)
	if err != nil {
		return p, err
	}
	// The names become paths.
	if p.Digest != digest || !hostName.MatchString(p.Name) || len(p.Hosts) == 0 {
		return p, errors.New("the loader's answer is not of this file")
	}
	for _, host := range p.Hosts {
		if !hostName.MatchString(host.Name) {
			return p, errors.New("the loader's answer holds no host name")
		}
	}
	return p, nil
}
