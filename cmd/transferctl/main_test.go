package main

import (
	"bytes"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/policy"
)

// names are the entries of a directory.
func names(t *testing.T, dir string) []string {
	t.Helper()
	var all []string
	for _, e := range must(os.ReadDir(dir))(t) {
		all = append(all, e.Name())
	}
	return all
}

func TestDevInitMakesAConfiguration(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	want := []string{
		"control-01.appliance", "control-01.authorization-signing.seed",
		"high-drop-01.appliance", "high-drop-01.receipt-signing-high.seed", "high-gateway-01.appliance",
		"low-drop-01.appliance", "low-drop-01.promotion-signing.seed", "low-drop-01.receipt-signing-low.seed",
		"low-gateway-01.appliance", "recipients", "source-01.appliance", "source-01.manifest-signing.seed", "source-policy.json",
	}
	if got := names(t, d.dir); !slices.Equal(got, want) {
		t.Fatalf("the files are %q, want %q", got, want)
	}
	if mode := must(os.Stat(d.dir))(t).Mode().Perm(); mode != 0o700 {
		t.Errorf("the directory has mode %o", mode)
	}
	for _, name := range want {
		wantMode := fs.FileMode(0o600)
		if name == "recipients" {
			wantMode = fs.ModeDir | 0o700
		}
		if mode := must(os.Stat(d.path(name)))(t).Mode(); mode != wantMode {
			t.Errorf("%s has mode %v", name, mode)
		}
	}

	roles := map[string]string{
		devControl: appliance.Control, devSource: appliance.Source,
		devHighGateway: appliance.HighGateway, devLowGateway: appliance.LowGateway,
		devHighDrop: appliance.HighDrop, devLowDrop: appliance.LowDrop,
	}
	own := map[string]appliance.KeyEntry{}
	configs := map[string]appliance.Config{}
	for id, role := range roles {
		c := must(appliance.Parse(read(t, d.record(id))))(t)
		if c.ApplianceID != id || c.Role != role || c.Environment != appliance.Development ||
			c.MaxPackageSize != limit || c.IssuedAt != at {
			t.Errorf("the record of %s: %s %s %s %d %d", id, c.ApplianceID, c.Role, c.Environment, c.MaxPackageSize, c.IssuedAt)
		}
		for _, k := range c.Keys {
			own[id+" "+k.Purpose] = k
			seeded := d.key(t, id, k.Purpose).VerifyKey().Bytes()
			if !bytes.Equal(seeded, k.PublicKey[:]) {
				t.Errorf("%s: the %s seed is not the record's key", id, k.Purpose)
			}
		}
		configs[id] = c
		line := accepted(t, invoke("config", "check", "--appliance", d.record(id)))
		if line["appliance_id"] != id || line["role"] != role {
			t.Errorf("config check of %s: %v", id, line)
		}
	}
	if len(own) != 5 {
		t.Errorf("%d own keys, want 5", len(own))
	}
	// Every key an appliance trusts from another is that one's own key.
	for id, c := range configs {
		for _, trust := range c.Trusted {
			if trust.Algorithm != crypto.AlgEd25519 {
				continue
			}
			if got := own[trust.ApplianceID+" "+trust.Purpose]; got.PublicKey != trust.PublicKey {
				t.Errorf("%s trusts a %s key that is not the one of %s", id, trust.Purpose, trust.ApplianceID)
			}
		}
	}
	trusted := func(id string) []string {
		var all []string
		for _, k := range configs[id].Trusted {
			all = append(all, k.ApplianceID+" "+k.Purpose)
		}
		return all
	}
	for id, want := range map[string][]string{
		devControl: {"high-drop-01 receipt-signing-high", "low-drop-01 receipt-signing-low"},
		devSource: {"control-01 authorization-signing", "high-recipient-01 recipient-high",
			"low-recipient-01 recipient-low"},
		devHighGateway: {"source-01 manifest-signing"},
		devLowGateway:  {"source-01 manifest-signing"},
		devHighDrop: {"source-01 manifest-signing", "low-drop-01 receipt-signing-low",
			"low-drop-01 promotion-signing"},
		devLowDrop: {"source-01 manifest-signing"},
	} {
		if got := trusted(id); !slices.Equal(got, want) {
			t.Errorf("%s trusts %q, want %q", id, got, want)
		}
	}

	line := accepted(t, invoke("config", "check", "--appliance", d.record(devSource),
		"--signing-key", d.seed(devSource, appliance.ManifestSigning), "--policy", d.path(policyFile)))
	if line["signing_key"] != appliance.ManifestSigning || line["policy"] != "synthetic-test" {
		t.Errorf("config check of SOURCE: %v", line)
	}
	must(policy.Parse(read(t, d.path(policyFile))))(t)

	// A second configuration shares no key with the first.
	other := newDeployment(t)
	for _, name := range want {
		if strings.HasSuffix(name, ".seed") && bytes.Equal(read(t, d.path(name)), read(t, other.path(name))) {
			t.Errorf("%s is the same in two configurations", name)
		}
	}
}

func TestDevInitAnswerHoldsNoKey(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "d")
	r := invoke("dev", "init", "--out", dir, "--max-package-size", "1", "--now", "5")
	line := accepted(t, r)
	if len(line) != 2 {
		t.Errorf("the answer has the members %v", line)
	}
	d := deployment{dir: dir}
	for _, name := range names(t, dir) {
		if !strings.HasSuffix(name, ".seed") {
			continue
		}
		seed := read(t, d.path(name))
		for _, out := range []string{r.stdout, r.stderr} {
			if strings.Contains(out, string(seed)) || strings.Contains(out, hex.EncodeToString(seed)) {
				t.Errorf("the output holds the seed in %s", name)
			}
		}
	}
	if c := must(appliance.Parse(read(t, d.record(devSource))))(t); c.IssuedAt != 5 || c.MaxPackageSize != 1 {
		t.Errorf("issued_at %d, limit %d", c.IssuedAt, c.MaxPackageSize)
	}
}

func TestDevInitReplacesNothing(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	kept := filepath.Join(root, "dir")
	if err := os.Mkdir(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(root, "link")
	if err := os.Symlink(filepath.Join(root, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{kept, dangling, file(t, []byte("kept"))} {
		refused(t, invoke("dev", "init", "--out", out, "--max-package-size", "10"), "OUTPUT_EXISTS")
	}
	if got := names(t, root); !slices.Equal(got, []string{"dir", "link"}) || len(names(t, kept)) != 0 {
		t.Errorf("something was written: %q, %q", got, names(t, kept))
	}
}

func TestDevInitRefusals(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "d")
	for _, size := range []string{"0", "-1", "07", "1e3", "67108865", "x"} {
		refused(t, invoke("dev", "init", "--out", out, "--max-package-size", size), "CONFIG_INVALID")
	}
	env := testEnvironment()
	env.random = broken{}
	silent(t, invokeIn(env, "dev", "init", "--out", out, "--max-package-size", "10"), exitFault)
	env.random = nil
	silent(t, invokeIn(env, "dev", "init", "--out", out, "--max-package-size", "10"), exitFault)
	silent(t, invoke("dev", "init", "--out", filepath.Join(out, "no", "parent"), "--max-package-size", "10"), exitFault)
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Errorf("a refused run made the directory: %v", err)
	}
	accepted(t, invoke("dev", "init", "--out", out, "--max-package-size", "67108864"))
}

func createArgs(d deployment, out string, more ...string) []string {
	return append([]string{"authorization", "create", "--appliance", d.record(devControl),
		"--signing-key", d.controlSeed(), "--out", out}, more...)
}

func TestAuthorizationCreateAndVerify(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	for _, route := range []string{"HIGH", "LOW"} {
		out := filepath.Join(t.TempDir(), "a")
		made := accepted(t, invoke(createArgs(d, out, "--route", route, "--valid-for", "60")...))
		if made["route"] != route || made["issuer"] != devControl ||
			made["issued_at"] != float64(at) || made["expires_at"] != float64(at+60) {
			t.Errorf("made %v", made)
		}
		digest := must(crypto.Sum(read(t, out)))(t)
		if made["authorization_digest"] != hex.EncodeToString(digest[:]) {
			t.Errorf("the digest is not the file's: %v", made)
		}
		if mode := must(os.Stat(out))(t).Mode().Perm(); mode != 0o600 {
			t.Errorf("mode %o", mode)
		}
		verify := func(now int) result {
			return invoke("authorization", "verify", "--appliance", d.record(devSource),
				"--authorization", out, "--now", strconv.Itoa(now))
		}
		r := verify(at)
		got := accepted(t, r)
		if len(got) != len(made) {
			t.Errorf("verify says %v, create said %v", got, made)
		}
		for name, value := range made {
			if got[name] != value {
				t.Errorf("%s: verify says %v, create said %v", name, got[name], value)
			}
		}
		if p := synthetic(at); strings.Contains(r.stdout, p.Who) || strings.Contains(r.stdout, p.What) {
			t.Errorf("the answer carries provenance: %s", r.stdout)
		}
		accepted(t, verify(at+59))
		refused(t, verify(at+60), "EXPIRED")
		refused(t, verify(at-1), "NOT_YET_VALID")
		// Without --now the system clock is read.
		accepted(t, invoke("authorization", "verify", "--appliance", d.record(devSource), "--authorization", out))
	}
}

func TestAuthorizationVerifyRefusals(t *testing.T) {
	t.Parallel()
	d, other := newDeployment(t), newDeployment(t)
	out := filepath.Join(t.TempDir(), "a")
	accepted(t, invoke(createArgs(d, out, "--route", "HIGH", "--valid-for", "60")...))
	envelope := read(t, out)
	verify := func(record, path string, more ...string) result {
		return invoke(append([]string{"authorization", "verify", "--appliance", record, "--authorization", path}, more...)...)
	}
	source := d.record(devSource)
	refused(t, verify(source, file(t, flipped(envelope, 0))), "BAD_SIGNATURE")
	refused(t, verify(other.record(devSource), out), "UNTRUSTED_KEY")
	refused(t, verify(source, file(t, make([]byte, 1025))), "TOO_LARGE")
	if r := verify(source, file(t, nil)); r.status != exitRefused {
		t.Errorf("an empty file: %+v", r)
	}
	refused(t, verify(d.record(devControl), out), "CONFIG_INVALID")
	refused(t, verify(file(t, []byte("no record")), out), "CONFIG_INVALID")
	refused(t, verify(filepath.Join(t.TempDir(), "absent"), out), "CONFIG_INVALID")
	refused(t, verify(production(t, source), out, "--now", strconv.Itoa(at)), "TEST_CLOCK_REFUSED")
	accepted(t, verify(production(t, source), out))
	silent(t, verify(source, filepath.Join(t.TempDir(), "absent")), exitFault)
	silent(t, verify(source, t.TempDir()), exitFault)
	// A pipe nobody writes to is not waited for.
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	silent(t, verify(source, pipe), exitFault)
}

func TestAuthorizationCreateRefusals(t *testing.T) {
	t.Parallel()
	d, other := newDeployment(t), newDeployment(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "a")
	create := func(record, seed, route, validity string) result {
		return invoke("authorization", "create", "--appliance", record, "--signing-key", seed,
			"--route", route, "--valid-for", validity, "--out", out)
	}
	control, seed := d.record(devControl), d.controlSeed()
	for name, c := range map[string]struct{ record, seed, route, validity, code string }{
		"not a CONTROL":      {d.record(devSource), seed, "HIGH", "60", "CONFIG_INVALID"},
		"production":         {production(t, control), seed, "HIGH", "60", "PRODUCTION_REFUSED"},
		"another's key":      {control, other.controlSeed(), "HIGH", "60", "CONFIG_INVALID"},
		"another purpose":    {control, d.seed(devSource, appliance.ManifestSigning), "HIGH", "60", "CONFIG_INVALID"},
		"a short seed":       {control, file(t, make([]byte, 31)), "HIGH", "60", "CONFIG_INVALID"},
		"a long seed":        {control, file(t, append(read(t, seed), 0)), "HIGH", "60", "CONFIG_INVALID"},
		"no seed":            {control, filepath.Join(dir, "absent"), "HIGH", "60", "CONFIG_INVALID"},
		"lower case":         {control, seed, "high", "60", "BAD_ROUTE"},
		"both routes":        {control, seed, "BOTH", "60", "BAD_ROUTE"},
		"no validity":        {control, seed, "LOW", "0", "BAD_VALIDITY"},
		"signed validity":    {control, seed, "LOW", "+5", "BAD_VALIDITY"},
		"ends out of range":  {control, seed, "LOW", strconv.Itoa(wire.MaxTime - at + 1), "BAD_VALIDITY"},
		"too large a number": {control, seed, "LOW", "99999999999999999999", "BAD_VALIDITY"},
	} {
		t.Run(name, func(t *testing.T) {
			refused(t, create(c.record, c.seed, c.route, c.validity), c.code)
		})
	}
	env := testEnvironment()
	env.random = broken{}
	silent(t, invokeIn(env, createArgs(d, out, "--route", "HIGH", "--valid-for", "60")...), exitFault)
	env.random = nil
	silent(t, invokeIn(env, createArgs(d, out, "--route", "HIGH", "--valid-for", "60")...), exitFault)
	if got := names(t, dir); len(got) != 0 {
		t.Fatalf("a refused run wrote %q", got)
	}

	accepted(t, create(control, seed, "LOW", "60"))
	first := read(t, out)
	refused(t, create(control, seed, "LOW", "60"), "OUTPUT_EXISTS")
	if !bytes.Equal(read(t, out), first) {
		t.Error("the output was replaced")
	}
	silent(t, invoke(createArgs(d, filepath.Join(dir, "no", "parent"), "--route", "LOW", "--valid-for", "60")...), exitFault)
}

func TestWriteNewFileReplacesNothing(t *testing.T) {
	t.Parallel()
	path := file(t, []byte("kept"))
	if err := writeNewFile(path, []byte("other")); err == nil {
		t.Fatal("an existing file was written")
	} else if code, ok := wire.CodeOf(err); !ok || code != outputExists {
		t.Errorf("the error is %v", err)
	}
	if got := read(t, path); string(got) != "kept" {
		t.Errorf("the file holds %q", got)
	}
}

func TestPackageInspect(t *testing.T) {
	t.Parallel()
	d, other := newDeployment(t), newDeployment(t)
	inspect := func(record string, data []byte) result {
		return invoke("package", "inspect", "--appliance", record, "--package", file(t, data))
	}
	gateway := d.record(devHighGateway)
	data := d.aPackage(t, "HIGH", []byte("opaque synthetic ciphertext"))
	got := accepted(t, inspect(gateway, data))
	digest := must(crypto.Sum(data))(t)
	if got["route"] != "HIGH" || got["source"] != devSource || got["package_size"] != float64(len(data)) ||
		got["package_digest"] != hex.EncodeToString(digest[:]) || got["ciphertext_size"] != float64(27) ||
		got["processed_at"] != float64(at) {
		t.Errorf("inspect: %v", got)
	}
	for _, id := range []string{devLowGateway, devHighDrop, devLowDrop} {
		accepted(t, inspect(d.record(id), data))
	}
	// An appliance that trusts no manifest key accepts no package.
	refused(t, inspect(d.record(devControl), data), "UNTRUSTED_KEY")
	refused(t, inspect(other.record(devHighGateway), data), "UNTRUSTED_KEY")
	// HIGH-DROP trusts these keys of LOW-DROP, each for its own purpose, and
	// neither signs a package.
	drop := d.record(devHighDrop)
	trusted := must(appliance.Parse(read(t, drop)))(t).Trusted
	for _, purpose := range []string{appliance.PromotionSigning, appliance.ReceiptSigningLow} {
		public := d.key(t, devLowDrop, purpose).VerifyKey().Bytes()
		if !slices.ContainsFunc(trusted, func(k appliance.TrustEntry) bool {
			return k.ApplianceID == devLowDrop && k.Purpose == purpose && bytes.Equal(k.PublicKey[:], public)
		}) {
			t.Fatalf("HIGH-DROP's record does not trust the %s key of %s", purpose, devLowDrop)
		}
		signed := d.aPackageOf(t, devLowDrop, purpose, "LOW", []byte("opaque synthetic ciphertext"))
		refused(t, inspect(drop, signed), "UNTRUSTED_KEY")
	}
	refused(t, inspect(gateway, flipped(data, 0)), "INCONSISTENT")
	for _, bad := range [][]byte{nil, data[:len(data)-1], append(bytes.Clone(data), 0), []byte("text")} {
		if r := inspect(gateway, bad); r.status != exitRefused {
			t.Errorf("%d bytes: %+v", len(bad), r)
		}
	}
	size := uint64(len(data))
	limited := func(n uint64) string { return rewritten(t, gateway, 5, func(any) any { return n }) }
	accepted(t, inspect(limited(size), data))
	refused(t, inspect(limited(size-1), data), "PACKAGE_OVER_LIMIT")
	refused(t, inspect(gateway, make([]byte, limit+1)), "PACKAGE_OVER_LIMIT")
	refused(t, inspect(gateway, make([]byte, wire.ParserCeiling+1)), "TOO_LARGE")
	refused(t, inspect(file(t, nil), data), "CONFIG_INVALID")
	silent(t, invoke("package", "inspect", "--appliance", gateway, "--package", t.TempDir()), exitFault)
}

func TestReceiptVerify(t *testing.T) {
	t.Parallel()
	d, other := newDeployment(t), newDeployment(t)
	verify := func(record string, data []byte) result {
		return invoke("receipt", "verify", "--appliance", record, "--receipt", file(t, data))
	}
	control := d.record(devControl)
	for _, c := range []struct{ collection, ingest, receiver, original string }{
		{"HIGH", "DIRECT", devHighDrop, "HIGH"},
		{"LOW", "DIRECT", devLowDrop, "LOW"},
		{"HIGH", "PROMOTED", devHighDrop, "LOW"},
	} {
		got := accepted(t, verify(control, d.aReceipt(t, c.collection, c.ingest)))
		if got["collection"] != c.collection || got["ingest"] != c.ingest || got["receiver"] != c.receiver ||
			got["original_route"] != c.original || got["outcome"] != "COLLECTED" {
			t.Errorf("%v: %v", c, got)
		}
		if _, promoted := got["promotion_digest"]; promoted != (c.ingest == "PROMOTED") {
			t.Errorf("%v: promotion digest %v", c, got)
		}
		if _, reason := got["reason"]; reason {
			t.Errorf("%v: a reason", c)
		}
	}
	envelope := d.aReceipt(t, "HIGH", "DIRECT")
	refused(t, verify(control, flipped(envelope, 0)), "BAD_SIGNATURE")
	refused(t, verify(other.record(devControl), envelope), "UNTRUSTED_KEY")
	refused(t, verify(d.record(devHighGateway), envelope), "UNTRUSTED_KEY")
	// HIGH-DROP trusts LOW-DROP's receipt key, not its own.
	refused(t, verify(d.record(devHighDrop), envelope), "UNTRUSTED_KEY")
	accepted(t, verify(d.record(devHighDrop), d.aReceipt(t, "LOW", "DIRECT")))
	// A key that a record holds or trusts for another purpose is no receipt
	// key, whichever level the receipt names. HIGH-DROP trusts LOW-DROP's
	// promotion key and SOURCE's manifest key, and CONTROL holds its own
	// authorization key.
	for _, c := range []struct {
		record, id, purpose string
	}{
		{d.record(devHighDrop), devLowDrop, appliance.PromotionSigning},
		{d.record(devHighDrop), devSource, appliance.ManifestSigning},
		{control, devControl, appliance.AuthorizationSigning},
	} {
		key := d.key(t, c.id, c.purpose)
		for _, collection := range []string{"HIGH", "LOW"} {
			refused(t, verify(c.record, d.aReceiptSignedBy(t, collection, "DIRECT", key)), "UNTRUSTED_KEY")
		}
	}
	refused(t, verify(control, make([]byte, 1025)), "TOO_LARGE")
	if r := verify(control, nil); r.status != exitRefused {
		t.Errorf("an empty file: %+v", r)
	}
	refused(t, verify(file(t, nil), envelope), "CONFIG_INVALID")
	silent(t, invoke("receipt", "verify", "--appliance", control, "--receipt", t.TempDir()), exitFault)
}

// withKey is the record with the public key of every trusted entry of a purpose
// replaced, its key id with it.
func withKey(t *testing.T, path, purpose string, public []byte) string {
	t.Helper()
	return withKeyIn(t, path, 7, purpose, public)
}

// withKeyIn is the record with the public key of every entry of a purpose in
// the list of field 6 (its own keys) or field 7 (the trusted ones) replaced,
// its key id with it.
func withKeyIn(t *testing.T, path string, field uint64, purpose string, public []byte) string {
	t.Helper()
	kid := must(crypto.KeyIDOf(public))(t)
	// An own entry numbers its fields from 1, a trusted one from 2, after the
	// appliance it belongs to.
	first := uint64(1)
	if field == 7 {
		first = 2
	}
	return rewritten(t, path, field, func(old any) any {
		entries, ok := old.([]any)
		if !ok {
			t.Fatal("no entries")
		}
		for _, item := range entries {
			entry, ok := item.(wire.Map)
			if !ok {
				t.Fatal("not an entry")
			}
			if name, _ := entry.Get(first); name != purpose {
				continue
			}
			for i := range entry {
				switch entry[i].Key {
				case first + 2:
					entry[i].Value = kid[:]
				case first + 3:
					entry[i].Value = public
				}
			}
		}
		return entries
	})
}

// One public key is not listed under two signing purposes, among a record's own
// keys and the ones it trusts: a key that signs for one purpose would
// otherwise be taken for another. Every command that reads the record refuses
// it, not only config check (PROVISIONAL, docs/requests/T-110.md).
func TestOneKeyOnePurpose(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	public := func(id, purpose string) []byte { return d.key(t, id, purpose).VerifyKey().Bytes() }
	const own, trusted = 6, 7
	for _, c := range []struct{ name, record string }{
		{"CONTROL trusts its own authorization key to sign HIGH receipts",
			withKeyIn(t, d.record(devControl), trusted, appliance.ReceiptSigningHigh,
				public(devControl, appliance.AuthorizationSigning))},
		{"CONTROL trusts its own authorization key to sign LOW receipts",
			withKeyIn(t, d.record(devControl), trusted, appliance.ReceiptSigningLow,
				public(devControl, appliance.AuthorizationSigning))},
		{"HIGH-DROP trusts one key for manifests and for promotions",
			withKeyIn(t, d.record(devHighDrop), trusted, appliance.ManifestSigning,
				public(devLowDrop, appliance.PromotionSigning))},
		{"HIGH-DROP trusts one key for LOW receipts and for promotions",
			withKeyIn(t, d.record(devHighDrop), trusted, appliance.ReceiptSigningLow,
				public(devLowDrop, appliance.PromotionSigning))},
		{"HIGH-DROP signs receipts with a key it trusts for manifests",
			withKeyIn(t, d.record(devHighDrop), own, appliance.ReceiptSigningHigh,
				public(devSource, appliance.ManifestSigning))},
		{"LOW-DROP signs receipts and promotions with one key",
			withKeyIn(t, d.record(devLowDrop), own, appliance.PromotionSigning,
				public(devLowDrop, appliance.ReceiptSigningLow))},
		{"SOURCE signs manifests with a key it trusts for authorizations",
			withKeyIn(t, d.record(devSource), own, appliance.ManifestSigning,
				public(devControl, appliance.AuthorizationSigning))},
	} {
		t.Run(c.name, func(t *testing.T) {
			refused(t, invoke("config", "check", "--appliance", c.record), "CONFIG_INVALID")
			// Nothing but the record is wrong here, so without this check each
			// of these is accepted or refused for another reason.
			refused(t, invoke("receipt", "verify", "--appliance", c.record,
				"--receipt", file(t, d.aReceipt(t, "HIGH", "DIRECT"))), "CONFIG_INVALID")
			refused(t, invoke("package", "inspect", "--appliance", c.record,
				"--package", file(t, d.aPackage(t, "HIGH", []byte("opaque synthetic ciphertext")))), "CONFIG_INVALID")
		})
	}

	// A receipt that CONTROL's own authorization key signed is a HIGH-DROP
	// receipt for a record that trusts that key as one, and for no other.
	forged := d.aReceiptSignedBy(t, "HIGH", "DIRECT", d.key(t, devControl, appliance.AuthorizationSigning))
	both := withKeyIn(t, d.record(devControl), trusted, appliance.ReceiptSigningHigh,
		public(devControl, appliance.AuthorizationSigning))
	refused(t, invoke("receipt", "verify", "--appliance", both, "--receipt", file(t, forged)), "CONFIG_INVALID")
	refused(t, invoke("receipt", "verify", "--appliance", d.record(devControl), "--receipt", file(t, forged)),
		"UNTRUSTED_KEY")
}

func TestConfigCheckRefusals(t *testing.T) {
	t.Parallel()
	d, other := newDeployment(t), newDeployment(t)
	source := d.record(devSource)
	check := func(record string, more ...string) result {
		return invoke(append([]string{"config", "check", "--appliance", record}, more...)...)
	}
	config := must(appliance.Parse(read(t, source)))(t)
	var high []byte
	for _, k := range config.Trusted {
		if k.Purpose == appliance.RecipientHigh {
			high = bytes.Clone(k.PublicKey[:])
		}
	}
	// A recipient of low order, an Ed25519 key of small order and one key for
	// both levels.
	zero := make([]byte, crypto.PublicKeySize)
	refused(t, check(withKey(t, source, appliance.RecipientHigh, zero)), "CONFIG_INVALID")
	refused(t, check(withKey(t, source, appliance.AuthorizationSigning, zero)), "CONFIG_INVALID")
	refused(t, check(withKey(t, source, appliance.RecipientLow, high)), "CONFIG_INVALID")

	refused(t, check(file(t, []byte("no record"))), "CONFIG_INVALID")
	refused(t, check(file(t, append(read(t, source), 0))), "CONFIG_INVALID")
	refused(t, check(file(t, make([]byte, appliance.Limit+1))), "CONFIG_INVALID")
	refused(t, check(source, "--signing-key", other.seed(devSource, appliance.ManifestSigning)), "CONFIG_INVALID")
	refused(t, check(source, "--signing-key", d.controlSeed()), "CONFIG_INVALID")
	refused(t, check(d.record(devHighGateway), "--signing-key", d.controlSeed()), "CONFIG_INVALID")
	policyPath := d.path(policyFile)
	refused(t, check(d.record(devControl), "--policy", policyPath), "CONFIG_INVALID")
	refused(t, check(source, "--policy", file(t, []byte("{}"))), "POLICY_INVALID")
	refused(t, check(source, "--policy", file(t, make([]byte, policy.Limit+1))), "POLICY_INVALID")
	refused(t, check(source, "--policy", filepath.Join(t.TempDir(), "absent")), "POLICY_INVALID")
	refused(t, check(production(t, source), "--policy", policyPath), "TEST_POLICY_REFUSED")
	got := accepted(t, check(production(t, source)))
	if got["environment"] != "production" {
		t.Errorf("%v", got)
	}
	if _, said := got["policy"]; said {
		t.Errorf("no policy was given: %v", got)
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		nil, {"dev"}, {"dev", "reset"}, {"send", "now"},
		{"config", "check"},
		{"config", "check", "--appliance"},
		{"config", "check", "--appliance", ""},
		{"config", "check", "--appliance", "--policy"},
		{"config", "check", "--appliance", "a", "--appliance", "a"},
		{"config", "check", "--appliance", "a", "--route", "HIGH"},
		{"config", "check", "--appliance=a"},
		{"config", "check", "a"},
		{"receipt", "verify", "--appliance", "a"},
		{"package", "inspect", "--package", "p"},
		{"authorization", "verify", "--appliance", "a", "--authorization", "b", "--now", "-1"},
		{"authorization", "verify", "--appliance", "a", "--authorization", "b", "--now", "01"},
		{"authorization", "verify", "--appliance", "a", "--authorization", "b", "--now", "253402300800"},
		{"dev", "init", "--out", "o", "--max-package-size", "1", "--now", "soon"},
		{"authorization", "create", "--appliance", "a", "--signing-key", "k", "--route", "HIGH",
			"--valid-for", "1", "--out", "o", "--now", "x"},
	} {
		r := invoke(args...)
		silent(t, r, exitUsage)
		if !strings.Contains(r.stderr, "usage:") {
			t.Errorf("%q: standard error %q", args, r.stderr)
		}
	}
}

func TestAnAnswerThatCannotBeWritten(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	for _, record := range []string{d.record(devSource), file(t, nil)} {
		env := testEnvironment()
		var stderr bytes.Buffer
		env.stdout, env.stderr = broken{}, &stderr
		if status := run([]string{"config", "check", "--appliance", record}, env); status != exitFault {
			t.Errorf("exit status %d", status)
		}
	}
}

func TestSystemReadsTheSystemSources(t *testing.T) {
	t.Parallel()
	env := system()
	if env.random != crypto.Random() || env.now == nil || env.stdout != os.Stdout || env.stderr != os.Stderr {
		t.Errorf("the system environment is %+v", env)
	}
}
