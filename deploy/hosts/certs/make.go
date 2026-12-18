package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

const (
	// days is how long a certificate is valid (PROVISIONAL, as appliance.py).
	days = 30
	// uid is the user of the container, as appliance.py.
	uid = "65532"
)

// What goes into the shell script and into a volume argument is held to these.
var (
	peerHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	safePath = regexp.MustCompile(`^/[A-Za-z0-9._/+-]+$`)
	baseLine = regexp.MustCompile(`(?m)^FROM (docker\.io/\S+@sha256:[0-9a-f]{64})(\s|$)`)
)

// The drops, each with the role the topology calls it by.
var drops = []struct {
	side, role string
	name       mtls.DropName
}{
	{"high", "HIGH-DROP", mtls.HighDropName},
	{"low", "LOW-DROP", mtls.LowDropName},
}

// The client certificates and the side of the drop each names.
var clients = []struct{ name, side string }{
	{"gateway-high", "high"},
	{"gateway-low", "low"},
	{"management-high", "high"},
	{"management-low", "low"},
	{"promotion", "high"},
}

// peers returns the host of each drop's URL, by side: the topology's, or, for a
// file with no drops, the address given for the drop's own network.
func peers(o options, p plan) (map[string]string, error) {
	given := map[string]string{"high": o.highDropAddress, "low": o.lowDropAddress}
	found := map[string]string{}
	for _, drop := range drops {
		if len(p.Drops) != 0 {
			if given[drop.side] != "" {
				return nil, errors.New("the topology gives the drops' addresses: give none here")
			}
			found[drop.side] = p.Drops[drop.role].Peer.Host
		} else {
			address, err := netip.ParseAddr(given[drop.side])
			if err != nil || !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
				return nil, fmt.Errorf("the topology has no drops: give --%s-drop-address, an IPv4 address", drop.side)
			}
			found[drop.side] = address.String()
		}
		if !peerHost.MatchString(found[drop.side]) {
			return nil, fmt.Errorf("%s has no usable peer host", drop.role)
		}
	}
	if found["high"] == found["low"] && len(p.Drops) == 0 {
		return nil, errors.New("the two drops have one address")
	}
	return found, nil
}

// script makes the authority and every certificate (PROVISIONAL, a
// cryptographic choice: docs/MULTIHOST.md section 5). Its first argument is
// where they go, its second where the authority's key is while it is needed.
// It ends by having openssl verify each certificate for its use, and each
// drop's for both its names.
func script(peer map[string]string) string {
	newKey := "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256"
	lines := []string{
		"set -eu", "umask 077", `cd "$1"`,
		`ca_key="$2/ca.key"`, `trap 'rm -f "$ca_key"' EXIT`,
		fmt.Sprintf(`%s -days %d -subj "/CN=synthetic development CA"`+
			` -addext "basicConstraints=critical,CA:TRUE,pathlen:0"`+
			` -addext "keyUsage=critical,keyCertSign"`+
			` -keyout "$ca_key" -out ca.pem`, newKey, days),
	}
	leaf := func(name, usage, names string) string {
		return fmt.Sprintf(`%s -days %d -subj "/CN=%s" -CA ca.pem -CAkey "$ca_key"`+
			` -addext "basicConstraints=critical,CA:FALSE"`+
			` -addext "keyUsage=critical,digitalSignature"`+
			` -addext "extendedKeyUsage=%s" -addext "subjectAltName=%s"`+
			` -keyout %s.key -out %s.pem`, newKey, days, name, usage, names, name, name)
	}
	var checks []string
	for _, drop := range drops {
		host, own := peer[drop.side], string(drop.name)
		certificate := "drop-" + drop.side + ".pem"
		verify := "openssl verify -CAfile ca.pem -purpose sslserver "
		names := "DNS:" + own
		checks = append(checks, verify+"-verify_hostname "+own+" "+certificate)
		if _, err := netip.ParseAddr(host); err == nil {
			names = "IP:" + host + "," + names
			checks = append(checks, verify+"-verify_ip "+host+" "+certificate)
		} else if host != own {
			names = "DNS:" + host + "," + names
			checks = append(checks, verify+"-verify_hostname "+host+" "+certificate)
		}
		lines = append(lines, leaf("drop-"+drop.side, "serverAuth", names))
	}
	for _, client := range clients {
		lines = append(lines, leaf(client.name, "clientAuth", "URI:urn:stp:synthetic:drop:"+client.side))
		checks = append(checks, "openssl verify -CAfile ca.pem -purpose sslclient "+client.name+".pem")
	}
	return strings.Join(append(lines, checks...), "\n") + "\n"
}

// opensslArgs runs the script in a container with no network. The authority's
// key stays in that container's memory file system and is gone when it exits.
func opensslArgs(name, image, directory, commands string) []string {
	return []string{
		"run", "--rm", "--pull=never", "--network=none", "--name", name + "-certificates",
		"--label", "stp.appliance=" + name, "--read-only", "--read-only-tmpfs=false",
		"--cap-drop=all", "--security-opt=no-new-privileges", "--http-proxy=false",
		"--userns=keep-id:uid=" + uid + ",gid=" + uid, "--user=" + uid + ":" + uid,
		"--tmpfs", "/tmp:rw,mode=1777", "--env", "HOME=/tmp",
		"--volume", directory + ":/out:z", image, "sh", "-c", commands, "sh", "/out", "/tmp",
	}
}

// makeBundles makes a directory for each host, and nothing if any step fails.
// The one place that holds every key is removed before it returns (removed, not
// wiped).
func makeBundles(ctx context.Context, o options, runProgram runner, p plan, topology []byte, stdout io.Writer) (err error) {
	peer, err := peers(o, p)
	if err != nil {
		return err
	}
	containerfile, err := readFile(o.containerfile)
	if err != nil {
		return fmt.Errorf("containerfile: %w", err)
	}
	base := baseLine.FindSubmatch(containerfile)
	if base == nil {
		return errors.New("the Containerfile pins no base image")
	}
	out, err := filepath.Abs(o.out)
	if err != nil || o.out == "" || !safePath.MatchString(out) {
		return errors.New("--out is not a path that a volume takes")
	}
	// Mkdir, not MkdirAll: what is there already is not touched.
	if err := os.Mkdir(out, 0o700); err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	provision := filepath.Join(out, ".provision")
	defer func() {
		removed := provision
		if err != nil {
			removed = out
		}
		if failed := os.RemoveAll(removed); failed != nil {
			err = errors.Join(err, fmt.Errorf("keys are left in %s: %w", removed, failed))
		}
	}()
	if err := os.Mkdir(provision, 0o700); err != nil {
		return fmt.Errorf("provisioning: %w", err)
	}
	if _, err := runProgram(ctx, nil, o.engine,
		opensslArgs(p.Name, string(base[1]), provision, script(peer))...); err != nil {
		return fmt.Errorf("making the certificates: %w", err)
	}
	for _, host := range p.Hosts {
		pins, held, err := pinsOf(host.Name, p.Digest, host.Directories, func(_ string, f file) ([]byte, error) {
			return readFile(filepath.Join(provision, f.from))
		})
		if err != nil {
			return fmt.Errorf("host %s: %w", host.Name, err)
		}
		if err := writeBundle(filepath.Join(out, host.Name), held, pins, topology); err != nil {
			return fmt.Errorf("host %s: %w", host.Name, err)
		}
		if err := report(stdout, host.Name, pins); err != nil {
			return err
		}
	}
	return nil
}

func writeBundle(bundle string, held map[string]map[string][]byte, pins, topology []byte) error {
	config := filepath.Join(bundle, "config")
	if err := os.MkdirAll(config, 0o700); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	all := map[string][]byte{
		filepath.Join(bundle, "pins.json"):     pins,
		filepath.Join(bundle, "topology.json"): topology,
	}
	for directory, files := range held {
		if err := os.Mkdir(filepath.Join(config, directory), 0o700); err != nil {
			return fmt.Errorf("bundle: %w", err)
		}
		for name, data := range files {
			all[filepath.Join(config, directory, name)] = data
		}
	}
	for path, data := range all {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return fmt.Errorf("bundle: %w", err)
		}
	}
	return nil
}
