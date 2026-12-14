package authorization

import (
	"errors"
	"fmt"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The codes that follow the contract's verification order. They are those of
// docs/ACCEPTANCE.md section 3.1, which marks them and the checks behind them
// provisional.
const (
	ConfigInvalid    wire.Code = "CONFIG_INVALID"
	TestClockRefused wire.Code = "TEST_CLOCK_REFUSED"
	NotYetValid      wire.Code = "NOT_YET_VALID"
	Expired          wire.Code = "EXPIRED"
)

// Record is an authorization whose signed record has passed the contract's
// verification. Being a Record says nothing about the time, about replay or
// about release policy.
type Record struct {
	Authorization
	// Digest is SHA-256 of the whole signed record: the authorization_digest
	// of the records that follow.
	Digest crypto.Digest
	// KeyID names the trusted key that signed.
	KeyID crypto.KeyID
}

// VerifyRecord runs steps 1 to 14 of PROTOCOL.md's verification order on a
// signed authorization, with the trusted keys of the purpose
// authorization-signing. A refusal carries the code of the first step that
// fails.
//
// It does not look at the time. SOURCE must use a Verifier; this is for a
// holder of the record that has no window to apply.
func VerifyRecord(envelope []byte, issuers wire.KeySet) (Record, error) {
	signed, err := wire.OpenSigned(envelope, Limit, issuers)
	if err != nil {
		return Record{}, fmt.Errorf("authorization: %w", err)
	}
	a, err := fromValue(signed.Payload)
	if err != nil {
		return Record{}, err
	}
	if a.Issuer != signed.Signer.ApplianceID {
		return Record{}, fmt.Errorf("authorization: %w",
			wire.Refusef(wire.IssuerMismatch, "the signer's key belongs to another appliance than the issuer"))
	}
	digest, err := crypto.Sum(envelope)
	if err != nil {
		return Record{}, fmt.Errorf("authorization: %w", err)
	}
	return Record{Authorization: a, Digest: digest, KeyID: signed.KeyID}, nil
}

// CheckWindow returns nil only if IssuedAt <= now < ExpiresAt, with now taken to
// the second, rounded down. At now = ExpiresAt the authorization is expired.
// There is no tolerance for a difference between clocks. The refusals are
// NOT_YET_VALID and EXPIRED. It says nothing about the signature.
func CheckWindow(a Authorization, now time.Time) error {
	seconds := now.Unix()
	if seconds < 0 || uint64(seconds) < a.IssuedAt {
		return wire.Refusef(NotYetValid, "before the authorization was issued")
	}
	if uint64(seconds) >= a.ExpiresAt {
		return wire.Refusef(Expired, "the authorization has expired")
	}
	return nil
}

// Clock says what time it is.
type Clock struct {
	// Now returns the time. It must be set.
	Now func() time.Time
	// Test says that the time is one a person chose, as with --now, and not the
	// system clock. A production appliance refuses such a clock.
	Test bool
}

// Verifier decides whether a SOURCE appliance accepts an authorization at the
// present time. The zero value accepts nothing. A Verifier is not changed after
// it is made.
type Verifier struct {
	issuers wire.KeySet
	now     func() time.Time
}

// NewVerifier returns a Verifier for the appliance whose record 10 this is,
// which is the appliance's own installed configuration. It runs steps 1 and 2
// of docs/ACCEPTANCE.md section 3.1:
//
//   - CONFIG_INVALID: the record is not a valid record 10 of a SOURCE, or
//     internal/crypto does not accept the key of one of its trusted
//     authorization-signing entries (provisional, and a cryptographic choice a
//     person has to confirm: docs/requests/T-004.md item 3);
//   - TEST_CLOCK_REFUSED: the environment is production and the clock is a test
//     clock.
//
// The authorized issuers are the record's trusted entries of the purpose
// authorization-signing (provisional).
func NewVerifier(applianceRecord []byte, clock Clock) (*Verifier, error) {
	config, err := appliance.Parse(applianceRecord)
	if err != nil {
		return nil, invalidConfig(err)
	}
	if config.Role != appliance.Source {
		return nil, invalidConfig(errors.New("the appliance is not a SOURCE"))
	}
	var trusted []wire.TrustedKey
	for _, entry := range config.Trusted {
		if entry.Purpose != appliance.AuthorizationSigning {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return nil, invalidConfig(fmt.Errorf("a trusted key of %s: %w", entry.ApplianceID, err))
		}
		trusted = append(trusted, wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key})
	}
	issuers, err := wire.NewKeySet(trusted)
	if err != nil {
		return nil, invalidConfig(err)
	}
	if clock.Now == nil {
		return nil, errors.New("authorization verifier: no clock")
	}
	if clock.Test && config.Environment == appliance.Production {
		return nil, wire.Refusef(TestClockRefused, "a production appliance reads the system clock only")
	}
	return &Verifier{issuers: issuers, now: clock.Now}, nil
}

// invalidConfig refuses a configuration. The cause is kept as text only, so
// that the code of a failed contract step is not taken for the answer.
func invalidConfig(cause error) error {
	return wire.Refusef(ConfigInvalid, "%v", cause)
}

// Verify runs steps 3 to 5 of docs/ACCEPTANCE.md section 3.1 on the bytes a
// scanner handed over: VerifyRecord, and then, reading the clock once, the
// window. Nothing of a refused authorization is returned.
//
// It does not detect replay and applies no release policy.
func (v *Verifier) Verify(envelope []byte) (Record, error) {
	if v == nil || v.now == nil {
		return Record{}, errors.New("authorization: the verifier was not made by NewVerifier")
	}
	record, err := VerifyRecord(envelope, v.issuers)
	if err != nil {
		return Record{}, err
	}
	if err := CheckWindow(record.Authorization, v.now()); err != nil {
		return Record{}, fmt.Errorf("authorization: %w", err)
	}
	return record, nil
}
