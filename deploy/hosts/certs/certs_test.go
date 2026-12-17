package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	loader        = "../topology.py"
	containerfile = "../../podman/Containerfile"
	threeHosts    = "../examples/three-hosts.json"
	singleHost    = "../../../schemas/topology/single-host.json"
)

// engine stands for the container engine: it runs the script it is given with
// the host's sh and openssl, on the directory of the /out volume, in place of
// starting a container. Every other program is run as it is.
func engine(t *testing.T) runner {
	t.Helper()
	return func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if name != "fake-engine" {
			return execute(ctx, stdin, name, args...)
		}
		if !slices.Contains(args, "--network=none") || !slices.Contains(args, "--pull=never") {
			return nil, errors.New("the container has a network or pulls")
		}
		directory := ""
		for _, arg := range args {
			if found, ok := strings.CutSuffix(arg, ":/out:z"); ok {
				directory = found
			}
		}
		at := slices.Index(args, "-c")
		return execute(ctx, nil, "sh", "-c", args[at+1], "sh", directory, t.TempDir())
	}
}

func invoke(t *testing.T, runProgram runner, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	status := run(t.Context(), args, runProgram, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func makeArgs(topology, out string, more ...string) []string {
	return append([]string{
		"make", "--topology", topology, "--out", out, "--loader", loader,
		"--containerfile", containerfile, "--engine", "fake-engine",
	}, more...)
}

var addresses = []string{"--high-drop-address", "192.0.2.10", "--low-drop-address", "198.51.100.10"}

// built makes the bundles of a topology and returns their directory.
func built(t *testing.T, topology string, more ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if status, _, stderr := invoke(t, engine(t), makeArgs(topology, out, more...)...); status != 0 {
		t.Fatalf("make: %s", stderr)
	}
	return out
}

func check(t *testing.T, topology, out, host string) (int, string) {
	t.Helper()
	status, stdout, stderr := invoke(t, execute, "check", "--topology", topology, "--loader", loader,
		"--host", host, "--dir", filepath.Join(out, host))
	return status, stdout + stderr
}

func contents(t *testing.T, root string) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // Under this test's own directory.
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		found[filepath.ToSlash(relative)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, certificate string) string {
	t.Helper()
	out, err := execute(t.Context(), nil, "openssl", "x509", "-in", certificate, "-noout", "-ext", "subjectAltName")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(list)
}

func TestThreeHosts(t *testing.T) {
	out := built(t, threeHosts)
	files := contents(t, out)

	directories := map[string][]string{}
	for path := range files {
		parts := strings.Split(path, "/")
		if len(parts) == 4 && !slices.Contains(directories[parts[0]], parts[2]) {
			directories[parts[0]] = append(directories[parts[0]], parts[2])
		}
		if strings.Contains(path, "ca.key") || strings.HasPrefix(path, ".") || strings.Contains(path, "management-low/") {
			t.Errorf("%s is left", path)
		}
	}
	for host, want := range map[string][]string{
		"transfer-example":  {"control-sync", "gateway-high", "gateway-low"},
		"high-drop-example": {"drop-high"},
		"low-drop-example":  {"drop-low", "promotion"},
	} {
		got := directories[host]
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s holds %v, want %v", host, got, want)
		}
		if status, output := check(t, threeHosts, out, host); status != 0 {
			t.Errorf("check %s: %s", host, output)
		}
		if files[host+"/topology.json"] != string(read(t, threeHosts)) {
			t.Errorf("%s has another topology", host)
		}
	}

	// Each private key is on one host, in one directory.
	keys := map[string]string{}
	for path, data := range files {
		if strings.HasSuffix(path, ".key") {
			if other, ok := keys[data]; ok {
				t.Errorf("%s and %s hold one key", path, other)
			}
			keys[data] = path
		}
	}
	if len(keys) != 6 {
		t.Errorf("%d keys are kept, want 6", len(keys))
	}

	for path, want := range map[string]string{
		"high-drop-example/config/drop-high/tls.pem": "IP Address:192.0.2.10, DNS:high-drop.synthetic.invalid",
		"low-drop-example/config/drop-low/tls.pem": "DNS:low-host.synthetic.invalid, " +
			"DNS:low-drop.synthetic.invalid",
		"transfer-example/config/gateway-high/client.pem": "URI:urn:stp:synthetic:drop:high",
		"transfer-example/config/gateway-low/client.pem":  "URI:urn:stp:synthetic:drop:low",
		"transfer-example/config/control-sync/client.pem": "URI:urn:stp:synthetic:drop:high",
		"low-drop-example/config/promotion/client.pem":    "URI:urn:stp:synthetic:drop:high",
		"low-drop-example/config/drop-low/management.pem": "URI:urn:stp:synthetic:drop:low",
	} {
		if got := names(t, filepath.Join(out, path)); got != want {
			t.Errorf("%s names %q, want %q", path, got, want)
		}
	}

	// A host's list holds its pins and nothing else.
	var list pinList
	if err := json.Unmarshal([]byte(files["high-drop-example/pins.json"]), &list); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, p := range list.Pins {
		listed = append(listed, p.Directory+"/"+p.File)
		digest, err := digestOf([]byte(files["high-drop-example/config/"+p.Directory+"/"+p.File]))
		if err != nil || digest != p.SHA256 {
			t.Errorf("%s/%s has another digest", p.Directory, p.File)
		}
	}
	want := []string{"drop-high/ca.pem", "drop-high/gateway.pem", "drop-high/management.pem", "drop-high/promotion.pem"}
	if !slices.Equal(listed, want) || list.Host != "high-drop-example" || list.Version != 1 {
		t.Errorf("pins %v of %q version %d", listed, list.Host, list.Version)
	}
}

func TestSingleHost(t *testing.T) {
	out := built(t, singleHost, addresses...)
	if status, output := check(t, singleHost, out, "local"); status != 0 {
		t.Fatal(output)
	}
	got := names(t, filepath.Join(out, "local/config/drop-low/tls.pem"))
	if got != "IP Address:198.51.100.10, DNS:low-drop.synthetic.invalid" {
		t.Errorf("drop-low names %q", got)
	}
	read(t, filepath.Join(out, "local/config/management-low/client.key"))
}

// A peer host that is the drop's own name is written once.
func TestOwnNameOnce(t *testing.T) {
	topology := filepath.Join(t.TempDir(), "topology.json")
	write(t, topology, bytes.Replace(read(t, threeHosts), []byte("low-host.synthetic.invalid"),
		[]byte("low-drop.synthetic.invalid"), 1))
	out := built(t, topology)
	if got := names(t, filepath.Join(out, "low-drop-example/config/drop-low/tls.pem")); got != "DNS:low-drop.synthetic.invalid" {
		t.Errorf("drop-low names %q", got)
	}
}

func TestLowNeverOnAHighRoute(t *testing.T) {
	out := built(t, singleHost, addresses...)
	files := contents(t, filepath.Join(out, "local/config"))
	low := []string{files["drop-low/tls.pem"], files["gateway-low/client.pem"], files["management-low/client.pem"]}
	for path, data := range files {
		directory, _, _ := strings.Cut(path, "/")
		l := layouts[directory]
		if l.drop == "high-drop.synthetic.invalid" && slices.Contains(low, data) {
			t.Errorf("%s holds a certificate of the LOW side", path)
		}
	}
}

// TestWrongNameAndWrongPinAreRefused shows what `certs check` refuses. It opens
// no connection: no handshake is refused here, and no file is compared with
// another by a TLS library. It shows that a bundle is refused at load or by
// pins.json when it holds the other drop's files.
func TestWrongNameAndWrongPinAreRefused(t *testing.T) {
	out := built(t, singleHost, addresses...)
	config := filepath.Join(out, "local/config")
	refused := func(name, because string, change map[string]string) {
		t.Helper()
		before := map[string][]byte{}
		for to, from := range change {
			path := filepath.Join(out, "local", to)
			before[path] = read(t, path)
			write(t, path, read(t, filepath.Join(out, "local", from)))
		}
		status, output := check(t, singleHost, out, "local")
		if status != 2 || !strings.Contains(output, because) {
			t.Errorf("%s: status %d, %s", name, status, output)
		}
		for path, data := range before {
			write(t, path, data)
		}
	}
	// The certificate and key of the other drop: a wrong name.
	refused("LOW identity at HIGH-DROP", "does not name the drop", map[string]string{
		"config/drop-high/tls.pem": "config/drop-low/tls.pem", "config/drop-high/tls.key": "config/drop-low/tls.key",
	})
	refused("LOW pin at the HIGH gateway", "pins.json is not the list", map[string]string{
		"config/gateway-high/drop.pem": "config/gateway-low/drop.pem",
	})
	refused("LOW role at HIGH-DROP", "pins.json is not the list", map[string]string{
		"config/drop-high/gateway.pem": "config/drop-low/gateway.pem",
	})
	refused("the key of another certificate", "not the key of its certificate", map[string]string{
		"config/gateway-high/client.key": "config/gateway-low/client.key",
	})

	extra := filepath.Join(config, "gateway-high/other.key")
	write(t, extra, []byte("x"))
	if status, output := check(t, singleHost, out, "local"); status != 2 || !strings.Contains(output, "not its own") {
		t.Errorf("an extra key: %d %s", status, output)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(config, "drop-other"), 0o700); err != nil {
		t.Fatal(err)
	}
	if status, output := check(t, singleHost, out, "local"); status != 2 || !strings.Contains(output, "no directory") {
		t.Errorf("an extra directory: %d %s", status, output)
	}
}

func TestCheckRefuses(t *testing.T) {
	out := built(t, threeHosts)
	bundle := filepath.Join(out, "high-drop-example")
	refused := func(name, topology, host, directory string) {
		t.Helper()
		status, stdout, _ := invoke(t, execute, "check", "--topology", topology, "--loader", loader,
			"--host", host, "--dir", directory)
		if status != 2 || stdout != "" {
			t.Errorf("%s: status %d, %q", name, status, stdout)
		}
	}
	refused("a host that is not in the file", threeHosts, "local", bundle)
	refused("another host's bundle", threeHosts, "low-drop-example", bundle)
	refused("no bundle", threeHosts, "high-drop-example", filepath.Join(out, "none"))

	// The same hosts in a file of other bytes.
	other := filepath.Join(t.TempDir(), "topology.json")
	write(t, other, append(read(t, threeHosts), '\n'))
	refused("another topology", other, "high-drop-example", bundle)

	list := filepath.Join(bundle, "pins.json")
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	refused("no pins.json", threeHosts, "high-drop-example", bundle)
	if err := os.Remove(filepath.Join(bundle, "config/drop-high/promotion.pem")); err != nil {
		t.Fatal(err)
	}
	refused("a missing pin", threeHosts, "high-drop-example", bundle)
}

func TestMakeRefuses(t *testing.T) {
	directory := t.TempDir()
	unpinned := filepath.Join(directory, "Containerfile")
	write(t, unpinned, []byte("FROM docker.io/library/golang:latest\n"))
	notATopology := filepath.Join(directory, "bad.json")
	write(t, notATopology, []byte("{}"))
	there := filepath.Join(directory, "there")
	write(t, there, nil)
	out := filepath.Join(directory, "out")
	flags := func(more ...string) []string { return makeArgs(singleHost, out, append(more, addresses...)...) }

	for name, c := range map[string]struct {
		args    []string
		because string
	}{
		"no command":         {nil, "make or check"},
		"an unknown command": {[]string{"open"}, "make or check"},
		"an unknown flag":    {flags("--wipe"), "flags"},
		"an argument":        {append(flags(), "x"), "no flags"},
		"no topology":        {makeArgs(filepath.Join(directory, "none"), out), "topology"},
		"a directory":        {makeArgs(directory, out), "regular file"},
		"a refused topology": {makeArgs(notATopology, out), "topology is refused"},
		"no addresses":       {makeArgs(singleHost, out), "high-drop-address"},
		"one address": {makeArgs(singleHost, out, "--high-drop-address", "192.0.2.1",
			"--low-drop-address", "192.0.2.1"), "one address"},
		"addresses and drops":          {makeArgs(threeHosts, out, addresses...), "give none"},
		"no Containerfile":             {flags("--containerfile", filepath.Join(directory, "none")), "containerfile"},
		"an unpinned image":            {flags("--containerfile", unpinned), "pins no base"},
		"an unsafe path":               {makeArgs(singleHost, out+":x", addresses...), "volume"},
		"a path that is there":         {makeArgs(singleHost, there, addresses...), "--out"},
		"an engine that fails":         {flags("--engine", "false"), "making the certificates"},
		"an engine that makes nothing": {flags("--engine", "true"), "host local"},
	} {
		status, _, stderr := invoke(t, engine(t), c.args...)
		if status != 2 || !strings.Contains(stderr, c.because) {
			t.Errorf("%s: status %d, %s", name, status, stderr)
		}
		if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: left %s", name, out)
		}
	}
}

// An answer of the loader that is not of the file is refused.
func TestLoaderAnswer(t *testing.T) {
	digest, err := digestOf(read(t, singleHost))
	if err != nil {
		t.Fatal(err)
	}
	for _, answer := range []string{
		"x",
		`{"name":"stp","topology_sha256":"0","hosts":[{"name":"local"}]}`,
		`{"name":"stp","topology_sha256":"` + digest + `","hosts":[{"name":"../x"}]}`,
	} {
		fake := func(context.Context, []byte, string, ...string) ([]byte, error) { return []byte(answer), nil }
		if status, _, _ := invoke(t, fake, makeArgs(singleHost, filepath.Join(t.TempDir(), "out"))...); status != 2 {
			t.Errorf("%s: status %d", answer, status)
		}
	}
}

// The directories and their TLS files are those of appliance.py.
func TestLayoutsAreTheAppliances(t *testing.T) {
	out, err := execute(t.Context(), nil, "python3", "-I", "-B", "-c",
		"import json,sys; sys.path.insert(0,'../../podman'); import appliance; print(json.dumps(appliance.CONFIG))")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]map[string]string
	if err := json.Unmarshal(out, &config); err != nil {
		t.Fatal(err)
	}
	for directory, files := range config {
		var want, got []string
		for name, origin := range files {
			if from, ok := strings.CutPrefix(origin, "tls/"); ok {
				want = append(want, name+"="+from)
			}
		}
		for _, f := range layouts[directory].files {
			got = append(got, f.name+"="+f.from)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", directory, got, want)
		}
	}
	for directory := range layouts {
		if _, ok := config[directory]; !ok {
			t.Errorf("%s is no directory of the appliance", directory)
		}
	}
}

// A HIGH client whose drop.pem is the LOW drop's certificate is refused even
// when pins.json is made again to list it: the pin is the drop's own, and a
// pins.json that agrees with the files shows nothing about which drop it is.
func TestHighClientPinnedToLowDropIsRefused(t *testing.T) {
	out := built(t, singleHost, addresses...)
	bundle := filepath.Join(out, "local")
	write(t, filepath.Join(bundle, "config/gateway-high/drop.pem"),
		read(t, filepath.Join(bundle, "config/gateway-low/drop.pem")))
	var list pinList
	if err := json.Unmarshal(read(t, filepath.Join(bundle, "pins.json")), &list); err != nil {
		t.Fatal(err)
	}
	for i, p := range list.Pins {
		if p.Directory == "gateway-high" && p.File == "drop.pem" {
			digest, err := digestOf(read(t, filepath.Join(bundle, "config/gateway-low/drop.pem")))
			if err != nil {
				t.Fatal(err)
			}
			list.Pins[i].SHA256 = digest
		}
	}
	data, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(bundle, "pins.json"), append(data, '\n'))
	status, output := check(t, singleHost, out, "local")
	if status != 2 || !strings.Contains(output, "does not name the drop") {
		t.Errorf("a HIGH client pinned to the LOW drop: status %d, %s", status, output)
	}
}
