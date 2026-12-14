package receipts

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	auditType = 9
	// AuditLimit is the limit of record 9.
	AuditLimit = 1024
	// maxSequence is the largest sequence number, 2^53-1.
	maxSequence = 1<<53 - 1
)

// The events a receiver records. Each is one of the names of
// schemas/audit-event.cddl.
const (
	EventWrongRoute      = "WRONG_ROUTE"
	EventPromotionFailed = "PROMOTION_FAILED"
	EventTransferFailed  = "TRANSFER_FAILED"
)

// LocalEvent is a record 9 with LOCAL evidence: something the appliance saw
// happen. It holds no free text.
type LocalEvent struct {
	Appliance  string
	Sequence   uint64
	OccurredAt uint64
	Event      string
	// TransferID is nil when the appliance names no transfer: it never names
	// one that no verified manifest named.
	TransferID *ID
	Reason     string
}

// EncodeLocalEvent returns the record 9 of the event under a new event id, whose
// random bits are read from random.
func EncodeLocalEvent(e LocalEvent, random io.Reader) ([]byte, error) {
	valid := wire.ValidApplianceID(e.Appliance) && e.Sequence <= maxSequence && e.OccurredAt <= wire.MaxTime &&
		(e.Event == EventWrongRoute || e.Event == EventPromotionFailed || e.Event == EventTransferFailed) &&
		reasonCode.MatchString(e.Reason) && (e.TransferID == nil || e.TransferID.valid())
	if !valid {
		return nil, fmt.Errorf("audit event: a field is outside the contract")
	}
	var id ID
	if _, err := io.ReadFull(random, id[6:]); err != nil {
		return nil, fmt.Errorf("audit event id: %w", err)
	}
	var milliseconds [8]byte
	binary.BigEndian.PutUint64(milliseconds[:], e.OccurredAt*1000)
	copy(id[:6], milliseconds[2:])
	id[6] = 0x70 | id[6]&0x0f
	id[8] = 0x80 | id[8]&0x3f
	record := wire.Map{
		{Key: uint64(0), Value: uint64(auditType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: id[:]},
		{Key: uint64(3), Value: e.Appliance},
		{Key: uint64(4), Value: e.Sequence},
		{Key: uint64(5), Value: e.OccurredAt},
		{Key: uint64(6), Value: e.Event},
		{Key: uint64(7), Value: "LOCAL"},
	}
	if e.TransferID != nil {
		record = append(record, wire.Pair{Key: uint64(8), Value: e.TransferID[:]})
	}
	record = append(record, wire.Pair{Key: uint64(10), Value: e.Reason})
	out, err := wire.Encode(record)
	if err != nil {
		return nil, fmt.Errorf("audit event: %w", err)
	}
	if len(out) > AuditLimit {
		return nil, fmt.Errorf("audit event: %d bytes", len(out))
	}
	return out, nil
}
