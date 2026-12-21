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
		entries = append(entries, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(name)})
	}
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
		for _, test := range []struct {
			label string
			names []string
			ok    bool
		}{
			{"exact", []string{tc.own}, true},
			{"absent", nil, false},
			{"other drop", []string{tc.other}, false},
			{"both", []string{tc.own, tc.other}, false},
			{"both reversed", []string{tc.other, tc.own}, false},
			{"repeated", []string{tc.own, tc.own}, false},
			{"extra", []string{tc.own, "urn:other"}, false},
			{"scheme case", []string{"URN" + tc.own[3:]}, false},
			{"name case", []string{strings.ToUpper(tc.own)}, false},
			{"escaped", []string{strings.Replace(tc.own, "stp", "%73tp", 1)}, false},
			{"fragment", []string{tc.own + "#"}, false},
			{"query", []string{tc.own + "?"}, false},
			{"slash", []string{tc.own + "/"}, false},
			{"space", []string{tc.own + " "}, false},
		} {
			t.Run(string(tc.drop)+"/"+test.label, func(t *testing.T) {
				role := a.client(t, func(c *x509.Certificate) {
					c.URIs = nil
					if test.names != nil {
						c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: roleSAN(t, test.names...)}}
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

func FuzzRoleSAN(f *testing.F) {
	const high = "urn:stp:synthetic:drop:high"
	const low = "urn:stp:synthetic:drop:low"
	f.Add(roleSAN(f, high))
	f.Add(roleSAN(f, low))
	f.Add(roleSAN(f, high, high))
	f.Add(roleSAN(f, high, low))
	f.Add([]byte{0x30, 1, 0x86})
	f.Add([]byte{0x30, 0, 0})
	f.Add([]byte{0x30, 2, 0xa6, 0})
	f.Fuzz(func(t *testing.T, der []byte) {
		for drop, want := range map[DropName]string{HighDropName: high, LowDropName: low} {
			if !drop.roleSANMatches(der) {
				continue
			}
			var names []asn1.RawValue
			rest, err := asn1.Unmarshal(der, &names)
			if err != nil || len(rest) != 0 {
				t.Fatal("accepted malformed SAN")
			}
			count := 0
			for _, v := range names {
				if v.Tag == 6 {
					count++
					if v.Class != asn1.ClassContextSpecific || v.IsCompound || string(v.Bytes) != want {
						t.Fatal("accepted wrong URI")
					}
				}
			}
			if count != 1 {
				t.Fatalf("accepted %d URI entries", count)
			}
		}
	})
}
