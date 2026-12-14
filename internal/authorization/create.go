package authorization

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

// maxMilliseconds is the first time a UUIDv7's 48-bit timestamp cannot hold.
const maxMilliseconds = 1 << 48

// NewTransferID returns a UUIDv7 for the time now, its other bits read from
// random, which is the system's cryptographic random source outside tests. A
// random source that fails or runs short is an error.
func NewTransferID(now time.Time, random io.Reader) (TransferID, error) {
	// Seconds are checked first: UnixMilli overflows for times far outside the
	// range.
	if seconds := now.Unix(); seconds < 0 || seconds > maxMilliseconds/1000 || now.UnixMilli() >= maxMilliseconds {
		return TransferID{}, errors.New("new transfer id: the time does not fit a UUIDv7")
	}
	if random == nil {
		return TransferID{}, errors.New("new transfer id: no source of randomness")
	}
	var id TransferID
	if _, err := io.ReadFull(random, id[6:]); err != nil {
		return TransferID{}, fmt.Errorf("new transfer id: read randomness: %w", err)
	}
	var milliseconds [8]byte
	binary.BigEndian.PutUint64(milliseconds[:], uint64(now.UnixMilli()))
	copy(id[:6], milliseconds[2:])
	id[6] = 0x70 | id[6]&0x0f
	id[8] = 0x80 | id[8]&0x3f
	return id, nil
}

// Request is what an operator asks to have authorized.
type Request struct {
	// Issuer is the appliance whose key will sign.
	Issuer string
	// Operator is empty where none is recorded.
	Operator   string
	Route      Route
	Provenance provenance.Provenance
	// Lifetime is how long the authorization is valid from now: whole seconds,
	// at least one. There is no default.
	Lifetime time.Duration
}

// New returns a new authorization for the request, with a new transfer id,
// issued at now (to the second, rounded down) and expiring Lifetime later. It
// refuses a request that would not make a valid record. random is as in
// NewTransferID.
func New(request Request, now time.Time, random io.Reader) (Authorization, error) {
	if request.Lifetime < time.Second || request.Lifetime%time.Second != 0 {
		return Authorization{}, errors.New("new authorization: the lifetime is not a whole number of seconds, at least one")
	}
	issued := now.Unix()
	if issued < 0 || issued > wire.MaxTime {
		return Authorization{}, errors.New("new authorization: the time is outside the contract's range")
	}
	id, err := NewTransferID(now, random)
	if err != nil {
		return Authorization{}, fmt.Errorf("new authorization: %w", err)
	}
	a := Authorization{
		TransferID: id,
		Issuer:     request.Issuer,
		IssuedAt:   uint64(issued),
		ExpiresAt:  uint64(issued) + uint64(request.Lifetime/time.Second),
		Route:      request.Route,
		Provenance: request.Provenance,
		Operator:   request.Operator,
	}
	if _, err := a.value(); err != nil {
		return Authorization{}, fmt.Errorf("new authorization: %w", err)
	}
	return a, nil
}

// Sign returns the signed record of the authorization: what a label carries. It
// refuses an authorization that is not a valid record, with the code a verifier
// would give. It cannot tell whether the key belongs to the appliance the
// record names as issuer; a verifier does.
func Sign(a Authorization, key crypto.SigningKey) ([]byte, error) {
	m, err := a.value()
	if err != nil {
		return nil, fmt.Errorf("sign authorization: %w", err)
	}
	payload, err := wire.Encode(m)
	if err != nil {
		return nil, fmt.Errorf("sign authorization: %w", err)
	}
	envelope, err := wire.Sign(payload, key, Limit)
	if err != nil {
		return nil, fmt.Errorf("sign authorization: %w", err)
	}
	return envelope, nil
}
