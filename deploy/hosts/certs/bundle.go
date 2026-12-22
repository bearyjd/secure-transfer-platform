package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	stpcrypto "github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

var hostName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// file is one TLS file of a configuration directory.
type file struct {
	name string // in the directory
	from string // as it was made
	pin  bool   // a program compares it: it is listed in pins.json
}

// layout is one directory's TLS files and the drop it is of: the one it serves,
// or the one it connects to.
type layout struct {
	drop   mtls.DropName
	server bool
	files  []file
}

func client(drop mtls.DropName, identity, server string) layout {
	return layout{drop: drop, files: []file{
		{"ca.pem", "ca.pem", true}, {"drop.pem", server + ".pem", true},
		{"client.pem", identity + ".pem", false}, {"client.key", identity + ".key", false},
	}}
}

func server(drop mtls.DropName, identity string, pins ...file) layout {
	return layout{drop: drop, server: true, files: append([]file{
		{"ca.pem", "ca.pem", true}, {"tls.pem", identity + ".pem", false}, {"tls.key", identity + ".key", false},
	}, pins...)}
}

// layouts holds the directories of appliance.py's CONFIG that take TLS files.
// The others of a host take none, and nothing is made for them here.
var layouts = map[string]layout{
	"control-sync": client(mtls.HighDropName, "management-high", "drop-high"),
	"gateway-high": client(mtls.HighDropName, "gateway-high", "drop-high"),
	"gateway-low":  client(mtls.LowDropName, "gateway-low", "drop-low"),
	"promotion":    client(mtls.HighDropName, "promotion", "drop-high"),
	// Held by a deployment of one host only: no service uses it.
	"management-low": client(mtls.LowDropName, "management-low", "drop-low"),
	"drop-high": server(mtls.HighDropName, "drop-high",
		file{"gateway.pem", "gateway-high.pem", true}, file{"management.pem", "management-high.pem", true},
		file{"promotion.pem", "promotion.pem", true}),
	"drop-low": server(mtls.LowDropName, "drop-low",
		file{"gateway.pem", "gateway-low.pem", true}, file{"management.pem", "management-low.pem", true}),
}

// load has mtls read a directory's files as its program will. It opens no
// connection, so what mtls judges at a connection is not judged here. Of a
// server it judges that the certificate names its own drop alone.
func load(l layout, files map[string][]byte) error {
	var err error
	if l.server {
		roles := map[string][]byte{}
		for _, f := range l.files {
			if f.pin && f.name != "ca.pem" {
				roles[strings.TrimSuffix(f.name, ".pem")] = files[f.name]
			}
		}
		_, err = mtls.NewServer(l.drop, mtls.ServerFiles{
			Certificate: files["tls.pem"], Key: files["tls.key"], ClientCA: files["ca.pem"], Roles: roles,
		})
	} else {
		// No connection is made to this URL.
		_, err = mtls.NewClient("https://"+string(l.drop)+":8443", l.drop, mtls.ClientFiles{
			ServerCA: files["ca.pem"], ServerCert: files["drop.pem"],
			ClientCert: files["client.pem"], ClientKey: files["client.key"],
		})
	}
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	return nil
}

// namesItsDrop refuses a client directory whose pinned drop certificate does
// not name the drop its route leads to, or names the other one too. mtls judges
// that at a connection only, so a HIGH client directory holding the LOW drop's
// certificate, with pins.json made again to list it, would pass without this.
// The names are read by openssl, as make has it check the certificates.
func namesItsDrop(ctx context.Context, runProgram runner, directory string, drop mtls.DropName, certificate []byte) error {
	out, err := runProgram(ctx, certificate, "openssl", "x509", "-noout", "-ext", "subjectAltName")
	if err != nil {
		return fmt.Errorf("%s/drop.pem: %w", directory, err)
	}
	other := mtls.LowDropName
	if drop == mtls.LowDropName {
		other = mtls.HighDropName
	}
	named := false
	_, list, _ := strings.Cut(string(out), "\n")
	for _, entry := range strings.Split(list, ",") {
		name, ok := strings.CutPrefix(strings.TrimSpace(entry), "DNS:")
		if !ok {
			continue
		}
		if strings.Contains(strings.ToLower(name), "*") ||
			strings.EqualFold(strings.TrimSuffix(name, "."), string(other)) {
			return fmt.Errorf("%s/drop.pem does not name the drop %s alone", directory, drop)
		}
		named = named || name == string(drop)
	}
	if !named {
		return fmt.Errorf("%s/drop.pem does not name the drop %s", directory, drop)
	}
	return nil
}

type pin struct {
	Directory string `json:"directory"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
}

type pinList struct {
	Version int    `json:"version"`
	Host    string `json:"host"`
	Digest  string `json:"topology_sha256"`
	Pins    []pin  `json:"pins"`
}

func digestOf(data []byte) (string, error) {
	digest, err := stpcrypto.Sum(data)
	if err != nil {
		return "", fmt.Errorf("digest: %w", err)
	}
	return hex.EncodeToString(digest[:]), nil
}

// pinsOf reads the TLS files of a host's directories, each through read, loads
// each directory with mtls, and returns the content of the host's pins.json.
func pinsOf(host, topologyDigest string, directories []string,
	read func(directory string, f file) ([]byte, error),
) ([]byte, map[string]map[string][]byte, error) {
	data, held, refused, err := pinsAndLoads(host, topologyDigest, directories, read)
	if err != nil {
		return nil, nil, err
	}
	if refused != nil {
		return nil, nil, refused
	}
	return data, held, nil
}

// pinsAndLoads is pinsOf, except that a directory mtls refuses to load does not
// stop the list: its refusal is returned apart, in refused, so that a check can
// also judge pins.json. After the first refusal no later directory is loaded,
// as pinsOf did, so mtls takes no more keys in a run that is refused; their
// files are still read and their pins listed. held has only the directories
// that loaded.
func pinsAndLoads(host, topologyDigest string, directories []string,
	read func(directory string, f file) ([]byte, error),
) (data []byte, held map[string]map[string][]byte, refused, err error) {
	list := pinList{Version: 1, Host: host, Digest: topologyDigest, Pins: []pin{}}
	held = map[string]map[string][]byte{}
	for _, directory := range slices.Sorted(slices.Values(directories)) {
		l, ok := layouts[directory]
		if !ok {
			continue
		}
		files := map[string][]byte{}
		for _, f := range l.files {
			content, err := read(directory, f)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s/%s: %w", directory, f.name, err)
			}
			files[f.name] = content
			if !f.pin {
				continue
			}
			digest, err := digestOf(content)
			if err != nil {
				return nil, nil, nil, err
			}
			list.Pins = append(list.Pins, pin{directory, f.name, digest})
		}
		if refused != nil {
			continue
		}
		if err := load(l, files); err != nil {
			refused = fmt.Errorf("%s: %w", directory, err)
			continue
		}
		held[directory] = files
	}
	data, err = json.Marshal(list)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pins: %w", err)
	}
	return append(data, '\n'), held, refused, nil
}

// checkBundle refuses a bundle unless its pins.json is, byte for byte, the list
// of this host's pins under this topology, its directories load, and it holds no
// directory and no certificate or key that is not this host's. A changed pin and
// a directory that does not load are both reported when both hold.
func checkBundle(ctx context.Context, runProgram runner, o options, p plan, stdout io.Writer) error {
	var directories []string
	found := false
	for _, host := range p.Hosts {
		if host.Name == o.host {
			directories, found = host.Directories, true
		}
	}
	if !found {
		return fmt.Errorf("the topology has no host %q", o.host)
	}
	config := filepath.Join(o.dir, "config")
	entries, err := os.ReadDir(config)
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() || !slices.Contains(directories, entry.Name()) {
			return fmt.Errorf("config/%s is no directory of this host", entry.Name())
		}
		if err := onlyItsTLSFiles(filepath.Join(config, entry.Name()), layouts[entry.Name()]); err != nil {
			return err
		}
	}
	expected, held, refused, err := pinsAndLoads(o.host, p.Digest, directories, func(directory string, f file) ([]byte, error) {
		return readFile(filepath.Join(config, directory, f.name))
	})
	if err != nil {
		return err
	}
	listed, err := readFile(filepath.Join(o.dir, "pins.json"))
	if err != nil {
		return errors.Join(fmt.Errorf("pins: %w", err), refused)
	}
	if string(listed) != string(expected) {
		return errors.Join(errors.New("pins.json is not the list of this host's pins under this topology: "+
			"a pin is missing, unlisted or changed, or the list is of another host or file"), refused)
	}
	if refused != nil {
		return refused
	}
	for _, directory := range slices.Sorted(maps.Keys(held)) {
		if l := layouts[directory]; !l.server {
			if err := namesItsDrop(ctx, runProgram, directory, l.drop, held[directory]["drop.pem"]); err != nil {
				return err
			}
		}
	}
	return report(stdout, o.host, listed)
}

// onlyItsTLSFiles refuses a certificate or key file that the layout does not
// put in the directory. Other files are the appliance's.
func onlyItsTLSFiles(directory string, l layout) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	for _, entry := range entries {
		extension := filepath.Ext(entry.Name())
		if (extension == ".pem" || extension == ".key") &&
			!slices.ContainsFunc(l.files, func(f file) bool { return f.name == entry.Name() }) {
			return fmt.Errorf("%s holds a certificate or key that is not its own", directory)
		}
	}
	return nil
}

// report prints the digest that a person compares over another path.
func report(stdout io.Writer, host string, pins []byte) error {
	digest, err := digestOf(pins)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "%s pins.json sha256 %s\n", host, digest); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	return nil
}
