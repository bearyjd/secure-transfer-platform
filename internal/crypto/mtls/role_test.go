package mtls

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
)

// Encode the entries directly so even the spelling of a trailing fragment
// delimiter survives issuance.
func roleSAN(t testing.TB, names ...string) []byte {
	t.Helper()
	var entries []asn1.RawValue
	for _, name := range names {
		entries = append(entries, uri(name))
	}
	return sanOf(t, entries...)
}

// uri is a GeneralName.uniformResourceIdentifier entry.
func uri(name string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(name)}
}

// dnsEntry is a GeneralName.dNSName entry.
func dnsEntry(name string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)}
}

// sanOf encodes the entries as a subjectAltName extension value.
func sanOf(t testing.TB, entries ...asn1.RawValue) []byte {
	t.Helper()
	der, err := asn1.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestRoleDrop(t *testing.T) {
	const high = "urn:stp:synthetic:drop:high"
	const low = "urn:stp:synthetic:drop:low"
	for _, tc := range []struct {
		drop       DropName
		own, other string
	}{{HighDropName, high, low}, {LowDropName, low, high}} {
		a := newCA(t)
		server := a.server(t, named(tc.drop))
		// The exact name wrapped as a constructed [6]: a URI entry whose
		// content is the name's own encoding, not the name.
		constructed := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: true,
			Bytes: sanOf(t, uri(tc.own))[2:]}
		for _, test := range []struct {
			label   string
			entries []asn1.RawValue
			ok      bool
		}{
			{"exact", []asn1.RawValue{uri(tc.own)}, true},
			{"exact and a DNS name", []asn1.RawValue{uri(tc.own), dnsEntry("role.synthetic.invalid")}, true},
			{"absent", nil, false},
			{"other drop", []asn1.RawValue{uri(tc.other)}, false},
			{"both", []asn1.RawValue{uri(tc.own), uri(tc.other)}, false},
			{"both reversed", []asn1.RawValue{uri(tc.other), uri(tc.own)}, false},
			{"repeated", []asn1.RawValue{uri(tc.own), uri(tc.own)}, false},
			{"extra", []asn1.RawValue{uri(tc.own), uri("urn:other")}, false},
			{"as a DNS name", []asn1.RawValue{dnsEntry(tc.own)}, false},
			{"constructed", []asn1.RawValue{constructed}, false},
			{"constructed, the bare name", []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6,
				IsCompound: true, Bytes: []byte(tc.own)}}, false},
			{"scheme case", []asn1.RawValue{uri("URN" + tc.own[3:])}, false},
			{"name case", []asn1.RawValue{uri(strings.ToUpper(tc.own))}, false},
			{"escaped", []asn1.RawValue{uri(strings.Replace(tc.own, "stp", "%73tp", 1))}, false},
			{"fragment", []asn1.RawValue{uri(tc.own + "#")}, false},
			{"query", []asn1.RawValue{uri(tc.own + "?")}, false},
			{"slash", []asn1.RawValue{uri(tc.own + "/")}, false},
			{"space", []asn1.RawValue{uri(tc.own + " ")}, false},
		} {
			t.Run(string(tc.drop)+"/"+test.label, func(t *testing.T) {
				var san []byte
				if test.entries != nil {
					san = sanOf(t, test.entries...)
					// The reader itself decides, so a refusal below is the
					// name's and not another check's.
					if got := tc.drop.roleSANMatches(san); got != test.ok {
						t.Fatalf("roleSANMatches = %t, want %t", got, test.ok)
					}
				}
				role := a.client(t, func(c *x509.Certificate) {
					c.URIs = nil
					if san != nil {
						c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}}
					}
				})
				files := a.filesOf(server, role)
				client := ClientFiles{ServerCA: a.cert, ServerCert: server.cert, ClientCert: role.cert, ClientKey: role.key}
				c, err := NewClient(testURL, tc.drop, client)
				if test.ok {
					mustServe(t, tc.drop, files)
					if c == nil || err != nil {
						t.Fatalf("exact URI: %v", err)
					}
				} else {
					mustRefuse(t, tc.drop, files)
					if c != nil || !errors.Is(err, ErrConfig) {
						t.Fatalf("client %t, error %v; want ErrConfig", c != nil, err)
					}
				}
			})
		}
	}
}

// A drop that is neither of the two is named by no role certificate, whichever
// drop's name the certificate has.
func TestNoRoleNamesAnUnknownDrop(t *testing.T) {
	for _, drop := range []DropName{"", "high", "HIGH-DROP.synthetic.invalid", "urn:stp:synthetic:drop:high"} {
		for _, name := range []string{"", "urn:stp:synthetic:drop:", "urn:stp:synthetic:drop:high", "urn:stp:synthetic:drop:low"} {
			if drop.roleSANMatches(roleSAN(t, name)) {
				t.Errorf("the name %q is taken for the drop %q", name, drop)
			}
		}
	}
}

func TestRoleKeyBelongsToOneDrop(t *testing.T) {
	for _, first := range []DropName{HighDropName, LowDropName} {
		second, _ := first.other()
		a, b, key := newCA(t), newCA(t), newKey(t)
		mustServe(t, first, a.filesOf(a.server(t, named(first)), a.clientOn(t, key, first)))
		mustServe(t, first, a.filesOf(a.server(t, named(first)), a.clientOn(t, key, first)))
		server := b.server(t, named(second))
		mustRefuse(t, second, b.filesOf(server, b.clientOn(t, key, second)))
		mustServe(t, second, b.filesOf(server, b.client(t, roleAt(second))))
	}
}

// derTLV reads one DER element without encoding/asn1, so the fuzz oracle
// does not share the reader's parser: class and constructed bits, the tag
// number (high-tag form minimal and above 30), the length (short form, or a
// minimal long form of at most four bytes) and the content.
func derTLV(b []byte) (class byte, compound bool, tag int, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, false, 0, nil, nil, false
	}
	class, compound, tag = b[0]>>6, b[0]&0x20 != 0, int(b[0]&0x1f)
	i := 1
	if tag == 0x1f {
		tag = 0
		for first := true; ; first = false {
			if i >= len(b) || (first && b[i] == 0x80) || tag > 1<<23 {
				return 0, false, 0, nil, nil, false
			}
			tag = tag<<7 | int(b[i]&0x7f)
			i++
			if b[i-1]&0x80 == 0 {
				break
			}
		}
		if tag < 0x1f {
			return 0, false, 0, nil, nil, false
		}
	}
	if i >= len(b) {
		return 0, false, 0, nil, nil, false
	}
	length := int(b[i])
	i++
	if length&0x80 != 0 {
		n := length & 0x7f
		if n == 0 || n > 4 || i+n > len(b) || b[i] == 0 {
			return 0, false, 0, nil, nil, false
		}
		length = 0
		for _, c := range b[i : i+n] {
			length = length<<8 | int(c)
		}
		i += n
		if length < 0x80 {
			return 0, false, 0, nil, nil, false
		}
	}
	if length > len(b)-i {
		return 0, false, 0, nil, nil, false
	}
	return class, compound, tag, b[i : i+length], b[i+length:], true
}

// sanNames is the oracle: whether der is exactly one SEQUENCE of
// context-specific entries holding one primitive [6] equal to want.
func sanNames(der []byte, want string) bool {
	class, compound, tag, entries, rest, ok := derTLV(der)
	if !ok || len(rest) != 0 || class != 0 || !compound || tag != 16 {
		return false
	}
	found := 0
	for len(entries) > 0 {
		var content []byte
		class, compound, tag, content, entries, ok = derTLV(entries)
		if !ok || class != 2 {
			return false
		}
		if tag == 6 {
			if compound || string(content) != want {
				return false
			}
			found++
		}
	}
	return found == 1
}

func FuzzRoleSAN(f *testing.F) {
	const high = "urn:stp:synthetic:drop:high"
	const low = "urn:stp:synthetic:drop:low"
	f.Add(roleSAN(f, high))
	f.Add(roleSAN(f, low))
	f.Add(roleSAN(f, high, high))
	f.Add(roleSAN(f, high, low))
	f.Add(sanOf(f, uri(high), dnsEntry("role.synthetic.invalid")))
	f.Add(sanOf(f, dnsEntry(high)))
	f.Add([]byte{0x30, 1, 0x86})
	f.Add([]byte{0x30, 0, 0})
	f.Add([]byte{0x30, 2, 0xa6, 0})
	f.Add([]byte{0x30, 0x81, 2, 0x86, 0})
	f.Add([]byte{0x30, 3, 0x9f, 0x1f, 0})
	f.Fuzz(func(t *testing.T, der []byte) {
		for drop, want := range map[DropName]string{HighDropName: high, LowDropName: low} {
			if got, oracle := drop.roleSANMatches(der), sanNames(der, want); got != oracle {
				t.Fatalf("%s: roleSANMatches = %t, independent DER reader = %t, for % x", drop, got, oracle, der)
			}
		}
	})
}
