package acceptance

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/ageopen"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_33: the opener is given an export that its checks refuse, or the wrong
// key (docs/ACCEPTANCE.md section 13.1). Each is refused with its step's code,
// nothing is written and no content reaches a file, and then the good case is
// opened.
func Test_AT_33(t *testing.T) {
	t.Parallel()
	opener := judge.Build(t, openerPackage)
	at33(t, judge.Build(t, sourcePackage), opener)
}

// openerPart is a group of refusals, on a bench of its own.
type openerPart func(testing.TB, judge.Program, judge.Program)

func at33(t testing.TB, source, opener judge.Program) {
	for _, part := range []openerPart{
		receiptsNotTaken, receiptsOfLowDrop, packagesNotTaken, packagesOverLimit, receiptsOfOtherPackages,
		ciphertextsNotOpened, authorizationsNotTaken, manifestsAgainstSealed, exportsNotTaken,
		openerConfigRefused, openerOutputsRefused, openerOrder,
	} {
		part(t, source, opener)
	}
}

// scene is a bench with one package and the run that opens it.
type scene struct {
	*openerBench
	p    sentPackage
	good opening
}

// shown shows the accepted case, with which a scene starts.
func (s scene) shown() scene {
	s.t.Helper()
	s.unseals("the accepted case", s.good)
	return s
}

// highScene is a HIGH package collected at HIGH-DROP.
func highScene(t testing.TB, source, opener judge.Program) scene {
	t.Helper()
	b := newOpenerBench(t, source, opener)
	p := b.usual("the HIGH package of the refusals", high)
	return scene{b, p, b.opening(p, records.HighDrop, dropReceipt(p.wrapped, records.HighDrop), high)}.shown()
}

// lowScene is a LOW package for both sets that HIGH-DROP received by promotion.
func lowScene(t testing.TB, source, opener judge.Program) scene {
	t.Helper()
	b := newOpenerBench(t, source, opener)
	p := b.usual("the LOW package of the refusals", low)
	return scene{b, p, b.opening(p, records.HighDrop, promotedReceipt(p.wrapped), high)}.shown()
}

// refusing runs the good case changed in one way.
func (s scene) refusing(label, code string, change func(o *opening)) {
	s.t.Helper()
	o := s.good
	change(&o)
	s.rejectsOpening(label, o, code, s.good)
}

// receiptWith is the good receipt of the HIGH scene with one change, signed by
// the key.
func (s scene) receiptWith(key records.SigningKey, change func(r *records.Receipt)) []byte {
	r := dropReceipt(s.p.wrapped, records.HighDrop)
	change(&r)
	return r.Signed(key)
}

// with gives the run this package and HIGH-DROP's receipt of it.
func (s scene) with(o *opening, p wrapped) {
	o.pkg = p.bytes
	o.receipt = s.signedBy(records.HighDrop, dropReceipt(p, records.HighDrop))
}

func receiptsNotTaken(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	own := s.world.highReceiptKey
	stranger := records.NewSigningKey(t)
	for _, c := range []struct {
		what, code string
		receipt    []byte
	}{
		{"a receipt with a changed signature", "BAD_SIGNATURE", changed(s.good.receipt, -1)},
		{"a receipt signed by a key the drop record does not own", "UNTRUSTED_KEY",
			s.receiptWith(stranger, func(*records.Receipt) {})},
		{"a receipt naming another appliance as receiver", "ISSUER_MISMATCH",
			s.receiptWith(own, func(r *records.Receipt) { r.Receiver = "high-drop-02" })},
		{"a receipt cut short", "MALFORMED", s.good.receipt[:len(s.good.receipt)-1]},
		{"a DUPLICATE receipt", "NOT_COLLECTED",
			s.receiptWith(own, func(r *records.Receipt) { r.Outcome = records.Duplicate })},
		{"a QUARANTINED receipt", "NOT_COLLECTED", s.receiptWith(own, func(r *records.Receipt) {
			r.Outcome, r.Reason = records.Quarantined, "CONFLICT"
		})},
	} {
		s.refusing(c.what, c.code, func(o *opening) { o.receipt = c.receipt })
	}

	// HIGH-DROP's record trusts LOW-DROP's receipts, for promotion. They are not
	// its own.
	l := lowScene(t, source, opener)
	l.refusing("at HIGH-DROP, a LOW receipt signed with the trusted LOW receipt key", "UNTRUSTED_KEY",
		func(o *opening) {
			o.receipt = l.signedBy(records.LowDrop, dropReceipt(l.p.wrapped, records.LowDrop))
		})
}

func receiptsOfLowDrop(t testing.TB, source, opener judge.Program) {
	t.Helper()
	b := newOpenerBench(t, source, opener)
	p := b.usual("a LOW package at LOW-DROP", low)
	s := scene{b, p, b.opening(p, records.LowDrop, dropReceipt(p.wrapped, records.LowDrop), low)}.shown()
	r := dropReceipt(p.wrapped, records.LowDrop)
	for _, c := range []struct {
		what string
		key  records.SigningKey
	}{
		{"LOW-DROP: a receipt signed by HIGH-DROP's key", b.world.highReceiptKey},
		{"LOW-DROP: a receipt signed by LOW-DROP's promotion key", b.world.promotionKey},
	} {
		s.refusing(c.what, "UNTRUSTED_KEY", func(o *opening) { o.receipt = r.Signed(c.key) })
	}
}

func packagesNotTaken(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	s.refusing("a changed ciphertext", "INCONSISTENT", func(o *opening) {
		o.pkg = records.Package(s.p.signed, changed(s.p.ciphertext, -1))
	})
	forged := s.p.wrapped
	forged.signed = changed(forged.signed, -1)
	forged.bytes = records.Package(forged.signed, forged.ciphertext)
	s.refusing("a changed manifest signature", "BAD_SIGNATURE", func(o *opening) { s.with(o, forged) })
	strangers := s.p.remade(records.NewSigningKey(t), s.p.ciphertext)
	s.refusing("a manifest key that is not trusted", "UNTRUSTED_KEY", func(o *opening) { s.with(o, strangers) })
	s.refusing("a package cut short", "MALFORMED", func(o *opening) { o.pkg = o.pkg[:len(o.pkg)-1] })
}

func packagesOverLimit(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	limited := func(n int) []byte {
		return s.world.appliance(records.HighDrop, uint64(n)).Bytes() //nolint:gosec // A length.
	}
	at := s.good
	at.drop = limited(len(s.p.bytes))
	s.unseals("a package exactly at max_package_size", at)
	s.refusing("a package over max_package_size", "PACKAGE_OVER_LIMIT",
		func(o *opening) { o.drop = limited(len(s.p.bytes) - 1) })
	s.refusing("over the limit, with the receipt of another package", "PACKAGE_OVER_LIMIT", func(o *opening) {
		o.drop = limited(len(s.p.bytes) - 1)
		o.receipt = s.receiptWith(s.world.highReceiptKey, func(r *records.Receipt) {
			r.CiphertextDigest = records.Digest([]byte("another ciphertext"))
		})
	})
}

func receiptsOfOtherPackages(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	another := s.usual("another HIGH package", high)
	s.refusing("the receipt of another transfer", "RECEIPT_MISMATCH", func(o *opening) {
		o.receipt = s.signedBy(records.HighDrop, dropReceipt(another.wrapped, records.HighDrop))
	})
	other := records.Digest([]byte("another record"))
	for _, c := range []struct {
		what   string
		change func(r *records.Receipt)
	}{
		{"transfer_id", func(r *records.Receipt) { r.TransferID = another.manifest.TransferID }},
		{"authorization_digest", func(r *records.Receipt) { r.AuthorizationDigest = other }},
		{"manifest_digest", func(r *records.Receipt) { r.ManifestDigest = other }},
		{"ciphertext_digest", func(r *records.Receipt) { r.CiphertextDigest = other }},
	} {
		s.refusing("a receipt with another "+c.what, "RECEIPT_MISMATCH", func(o *opening) {
			o.receipt = s.receiptWith(s.world.highReceiptKey, c.change)
		})
	}
	// A receipt's original_route changes alone only for a LOW package: a DIRECT
	// HIGH receipt of it is a valid record whose original_route is HIGH.
	l := lowScene(t, source, opener)
	l.refusing("a receipt with another original_route", "RECEIPT_MISMATCH", func(o *opening) {
		r := dropReceipt(l.p.wrapped, records.HighDrop)
		r.OriginalRoute = high
		o.receipt = l.signedBy(records.HighDrop, r)
	})
}

func ciphertextsNotOpened(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	s.refusing("the LOW identity for a HIGH package", "CANNOT_DECRYPT",
		func(o *opening) { o.identity = s.identity(low) })
	s.refusing("a new identity", "CANNOT_DECRYPT",
		func(o *opening) { o.identity = []byte(ageopen.NewKey(t).Identity()) })

	// Contents of several chunks, so that a program that writes what it has
	// decrypted before it has decrypted it all is seen.
	p := s.sealed("several chunks", high, s.source.content("several chunks", largeContent), true)
	large := scene{s.openerBench, p,
		s.opening(p, records.HighDrop, dropReceipt(p.wrapped, records.HighDrop), high)}.shown()
	key := s.source.signer
	last := p.remade(key, changed(p.ciphertext, -1))
	large.refusing("a ciphertext changed in its last chunk, under a manifest signed for it", "CANNOT_DECRYPT",
		func(o *opening) { large.with(o, last) })
	short := p.remade(key, p.ciphertext[:len(p.ciphertext)-1])
	large.refusing("a ciphertext cut short, under a manifest signed for it", "CANNOT_DECRYPT",
		func(o *opening) { large.with(o, short) })
}

func authorizationsNotTaken(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	stranger := records.NewSigningKey(t)
	another := s.control()
	another.Keys = []records.KeyEntry{records.OwnKey(records.AuthorizationSigning, stranger.Public)}
	s.refusing("a control record whose authorization-signing key is not the one that signed", "UNTRUSTED_KEY",
		func(o *opening) { o.control = another.Bytes() })
	renamed := s.control()
	renamed.ID = "control-02"
	s.refusing("a control record of another appliance_id with that key", "ISSUER_MISMATCH",
		func(o *opening) { o.control = renamed.Bytes() })
}

// manifestsAgainstSealed signs again a manifest that says something else than
// the sealed authorization, with a receipt that matches it.
func manifestsAgainstSealed(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	key := s.source.signer
	digest := s.p.remade(key, s.p.ciphertext, func(m *records.Manifest) {
		m.AuthorizationDigest = records.Digest([]byte("another authorization"))
	})
	s.refusing("a manifest with another authorization_digest than the sealed authorization",
		"AUTHORIZATION_MISMATCH", func(o *opening) { s.with(o, digest) })
	id := s.p.remade(key, s.p.ciphertext, func(m *records.Manifest) {
		m.TransferID = records.NewTransferID("another than the sealed one")
	})
	s.refusing("a manifest with another transfer_id than the sealed authorization", "AUTHORIZATION_MISMATCH",
		func(o *opening) { s.with(o, id) })
	asLow := s.p.remade(key, s.p.ciphertext, func(m *records.Manifest) {
		m.Route, m.Recipients = low, []string{high, low}
	})
	s.refusing("a manifest saying LOW for a sealed HIGH authorization", "AUTHORIZATION_MISMATCH",
		func(o *opening) {
			o.pkg = asLow.bytes
			o.receipt = s.signedBy(records.HighDrop, promotedReceipt(asLow))
		})

	l := lowScene(t, source, opener)
	asHigh := l.p.remade(l.source.signer, l.p.ciphertext, func(m *records.Manifest) {
		m.Route, m.Recipients = high, []string{high}
	})
	l.refusing("a manifest saying HIGH for a sealed LOW authorization", "AUTHORIZATION_MISMATCH",
		func(o *opening) { l.with(o, asHigh) })
}

// exportsNotTaken are directories that are not in the form of section 12.2.
func exportsNotTaken(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	// aside moves an entry of the export beside it, out of the way.
	aside := func(export, name string) (string, string) {
		from, to := filepath.Join(export, name), filepath.Join(filepath.Dir(export), "in", name)
		s.mustPrepare(os.Rename(from, to))
		return from, to
	}
	add := func(export, name string) string {
		s.mustPrepare(os.WriteFile(filepath.Join(export, name), []byte("synthetic"), 0o600))
		return export
	}
	cases := map[string]func(export string) string{
		"--export with a third entry":         func(export string) string { return add(export, "notes") },
		"--export with a third, hidden entry": func(export string) string { return add(export, ".notes") },
		"--export that is a link to the export": func(export string) string {
			link := filepath.Join(filepath.Dir(export), "link")
			s.mustPrepare(os.Symlink(export, link))
			return link
		},
		"--export that is a file": func(export string) string { return filepath.Join(export, "package.pkg") },
		"--export that is not there": func(export string) string {
			return filepath.Join(filepath.Dir(export), "no-export")
		},
	}
	for _, name := range []string{"package.pkg", "receipt.cose"} {
		cases["--export without "+name] = func(export string) string {
			aside(export, name)
			return export
		}
		cases["--export with a link in place of "+name] = func(export string) string {
			from, to := aside(export, name)
			s.mustPrepare(os.Symlink(to, from))
			return export
		}
		cases["--export with a directory in place of "+name] = func(export string) string {
			from, _ := aside(export, name)
			s.mustPrepare(os.Mkdir(from, 0o700))
			return export
		}
	}
	for _, what := range sortedKeys(cases) {
		s.refusing(what, "EXPORT_INVALID", func(o *opening) { o.arrange = cases[what] })
	}
}

// openerConfigRefused are the files of the first two steps.
func openerConfigRefused(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	identity := string(s.identity(high))
	small := s.drop(records.HighDrop)
	for _, c := range []struct{ what, identity string }{
		{"an identity file with a line end after the key", identity + "\n"},
		{"an identity file with a carriage return and a line end", identity + "\r\n"},
		{"an identity file with a space before the key", " " + identity},
		{"an identity file with two keys", identity + identity},
		{"an identity file with a key cut short", identity[:len(identity)-1]},
		{"an empty identity file", ""},
	} {
		s.refusing(c.what, "CONFIG_INVALID", func(o *opening) { o.identity = []byte(c.identity) })
	}

	drop, control := s.good.drop, s.good.control
	s.refusing("CONTROL's record as --drop-appliance", "CONFIG_INVALID", func(o *opening) { o.drop = control })
	s.refusing("a drop's record as --control-appliance", "CONFIG_INVALID", func(o *opening) { o.control = drop })
	s.refusing("the two appliance files each given as the other", "CONFIG_INVALID",
		func(o *opening) { o.drop, o.control = control, drop })
	s.refusing("SOURCE's record as --drop-appliance", "CONFIG_INVALID",
		func(o *opening) { o.drop = s.source.sourceAppliance().Bytes() })
	s.refusing("a drop appliance file that is not there", "CONFIG_INVALID",
		func(o *opening) { o.dropPath = filepath.Join(s.root, "no-appliance") })
	s.refusing("a control appliance file that is not a record", "CONFIG_INVALID",
		func(o *opening) { o.control = []byte("synthetic") })
	small.Trusted = append(small.Trusted,
		records.Trusted(otherSource, records.ManifestSigning, smallOrderKey()))
	s.refusing("a manifest-signing key of small order", "CONFIG_INVALID",
		func(o *opening) { o.drop = small.Bytes() })
	weak := s.control()
	weak.Keys = []records.KeyEntry{records.OwnKey(records.AuthorizationSigning, smallOrderKey())}
	s.refusing("an authorization-signing key of small order", "CONFIG_INVALID",
		func(o *opening) { o.control = weak.Bytes() })

	production := s.drop(records.HighDrop)
	production.Environment = records.Production
	s.refusing("a production drop record", "PRODUCTION_REFUSED", func(o *opening) { o.drop = production.Bytes() })
	controlProduction := s.control()
	controlProduction.Environment = records.Production
	s.refusing("a production control record", "PRODUCTION_REFUSED",
		func(o *opening) { o.control = controlProduction.Bytes() })
}

func openerOutputsRefused(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	at := func(run string) string { return filepath.Join(run, "to", "opened") }
	made := func(err error, out string) string {
		s.mustPrepare(err)
		return out
	}
	for _, c := range []struct {
		what, code string
		out        func(run string) string
	}{
		{"--out that is an empty directory", "OUTPUT_EXISTS",
			func(run string) string { return made(os.Mkdir(at(run), 0o700), at(run)) }},
		{"--out that is a directory with a file", "OUTPUT_EXISTS", func(run string) string {
			s.mustPrepare(os.Mkdir(at(run), 0o700))
			return made(os.WriteFile(filepath.Join(at(run), "content"), []byte("synthetic"), 0o600), at(run))
		}},
		{"--out that is a file", "OUTPUT_EXISTS",
			func(run string) string { return made(os.WriteFile(at(run), []byte("synthetic"), 0o600), at(run)) }},
		{"--out that is a link to nothing", "OUTPUT_EXISTS",
			func(run string) string { return made(os.Symlink(filepath.Join(run, "nothing"), at(run)), at(run)) }},
		{"--out in a directory that is not there", "OUTPUT_UNAVAILABLE",
			func(run string) string { return filepath.Join(run, "to", "missing", "opened") }},
		{"--out inside --export", "OUTPUT_UNAVAILABLE",
			func(run string) string { return filepath.Join(run, "export", "opened") }},
		{"--out inside --export through a link", "OUTPUT_UNAVAILABLE", func(run string) string {
			link := filepath.Join(run, "to", "link")
			return made(os.Symlink(filepath.Join(run, "export"), link), filepath.Join(link, "opened"))
		}},
	} {
		s.refusing(c.what, c.code, func(o *opening) { o.out = c.out })
	}
}

// openerOrder gives runs two faults: the first check of the table names its own.
func openerOrder(t testing.TB, source, opener judge.Program) {
	t.Helper()
	s := highScene(t, source, opener)
	corrupt := records.Package(s.p.signed, changed(s.p.ciphertext, -1))
	stranger := records.NewSigningKey(t)
	production := s.drop(records.HighDrop)
	production.Environment = records.Production
	taken := func(run string) string {
		out := filepath.Join(run, "to", "opened")
		s.mustPrepare(os.Mkdir(out, 0o700))
		return out
	}
	third := func(export string) string {
		s.mustPrepare(os.WriteFile(filepath.Join(export, "notes"), []byte("synthetic"), 0o600))
		return export
	}
	badReceipt := s.receiptWith(stranger, func(*records.Receipt) {})
	for _, c := range []struct {
		what, code string
		change     func(o *opening)
	}{
		{"a bad receipt and a bad package", "UNTRUSTED_KEY",
			func(o *opening) { o.receipt, o.pkg = badReceipt, corrupt }},
		{"a DUPLICATE receipt and a bad package", "NOT_COLLECTED", func(o *opening) {
			o.receipt = s.receiptWith(s.world.highReceiptKey,
				func(r *records.Receipt) { r.Outcome = records.Duplicate })
			o.pkg = corrupt
		}},
		{"a bad identity file and a production record", "CONFIG_INVALID",
			func(o *opening) { o.identity, o.drop = []byte("synthetic"), production.Bytes() }},
		{"a production record and a third entry", "PRODUCTION_REFUSED",
			func(o *opening) { o.drop, o.arrange = production.Bytes(), third }},
		{"a third entry and --out taken", "EXPORT_INVALID",
			func(o *opening) { o.arrange, o.out = third, taken }},
		{"--out taken and a bad receipt", "OUTPUT_EXISTS",
			func(o *opening) { o.out, o.receipt = taken, badReceipt }},
		{"the receipt of another package and the wrong identity", "RECEIPT_MISMATCH", func(o *opening) {
			o.receipt = s.receiptWith(s.world.highReceiptKey, func(r *records.Receipt) {
				r.CiphertextDigest = records.Digest([]byte("another ciphertext"))
			})
			o.identity = s.identity(low)
		}},
	} {
		s.refusing(c.what, c.code, c.change)
	}
}
