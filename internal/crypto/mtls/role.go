package mtls

import (
	"crypto/x509"
	"encoding/asn1"
)

// roleNamedBy uses the signed SAN bytes. Certificate.URIs has already
// parsed the names and can lose distinctions such as an empty fragment.
func (drop DropName) roleNamedBy(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		// x509.ParseCertificate rejects duplicate extensions.
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return drop.roleSANMatches(ext.Value)
		}
	}
	return false
}

func (drop DropName) roleSANMatches(der []byte) bool {
	var want string
	switch drop {
	case HighDropName:
		want = "urn:stp:synthetic:drop:high"
	case LowDropName:
		want = "urn:stp:synthetic:drop:low"
	default:
		return false
	}

	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return false
	}
	found := false
	for entries := seq.Bytes; len(entries) > 0; {
		var name asn1.RawValue
		entries, err = asn1.Unmarshal(entries, &name)
		if err != nil || name.Class != asn1.ClassContextSpecific {
			return false
		}
		if name.Tag == 6 { // GeneralName.uniformResourceIdentifier
			if name.IsCompound || found || string(name.Bytes) != want {
				return false
			}
			found = true
		}
	}
	return found
}
