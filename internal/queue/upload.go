package queue

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

// ingestPath is the receiver's endpoint for a gateway's upload.
const ingestPath = "/v1/ingest/direct"

// The time one attempt may take: a base, and a second for each slice of the
// package. Both are PROVISIONAL (docs/requests/T-070.md).
const (
	attemptBase  = 30 * time.Second
	attemptSlice = 256 << 10
)

// attemptTimeout bounds one attempt with a package of the size.
func attemptTimeout(size int) time.Duration {
	return attemptBase + time.Duration(size/attemptSlice)*time.Second
}

// upload gives each queued package exactly one attempt, in ascending order of
// transfer id. A fault with one package does not keep the others from theirs.
func (r *run) upload(ctx context.Context) error {
	var errs []error
	for _, id := range slices.Sorted(maps.Keys(r.store.records)) {
		if rec := r.store.records[id]; rec.State == stateQueued {
			if err := r.send(ctx, id, rec); err != nil {
				errs = append(errs, fmt.Errorf("queue: upload %s: %w", id, err))
			}
		}
	}
	return errors.Join(errs...)
}

// send checks the stored package once more and sends it.
func (r *run) send(ctx context.Context, id string, rec record) error {
	content, err := r.queued(id, rec)
	if err != nil {
		return err
	}
	if content == nil {
		return r.unqueue(id, CodeQueueCorrupt)
	}
	// What was good enough to queue may not be good enough to send: the
	// appliance record may have changed since, or the record may not be one this
	// program wrote.
	code := CodePackageOverLimit
	if rec.Size <= r.config.MaxPackageSize {
		if code, err = r.verify(content, id); err != nil {
			return err
		}
	}
	if code != "" {
		return r.unqueue(id, code)
	}
	p := Package{TransferID: id, Digest: rec.Digest}
	answer, err := r.attempt(ctx, p, content)
	if err != nil {
		return err // the package stays queued
	}
	switch {
	case answer.Result != "":
		r.reach(PointUploadAnswered)
		rec.State = stateAcknowledged
		if err := r.store.put(id, rec); err != nil {
			return err
		}
		r.report.Acknowledged = append(r.report.Acknowledged, Acknowledged{Package: p, Result: answer.Result})
		r.reach(PointAckRecorded)
	case answer.Held:
		rec.State, rec.Code = stateHeld, answer.Code
		if err := r.store.put(id, rec); err != nil {
			return err
		}
		r.report.Held = append(r.report.Held, Coded{Package: p, Code: answer.Code})
	default:
		r.report.Pending = append(r.report.Pending, Coded{Package: p, Code: answer.Code})
	}
	return nil
}

// attempt makes one attempt. The error is a fault of this program, not of the
// network or of the receiver.
func (r *run) attempt(ctx context.Context, p Package, content []byte) (Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout(len(content)))
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		r.config.Sender.URL()+ingestPath, bytes.NewReader(content))
	if err != nil {
		return Answer{}, fmt.Errorf("make the request: %w", err)
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := r.config.Sender.Do(request)
	switch {
	case errors.Is(err, mtls.ErrPeerUntrusted):
		return Answer{Code: CodeServerUntrusted}, nil
	case errors.Is(err, mtls.ErrRequest):
		return Answer{}, fmt.Errorf("send: %w", err)
	case err != nil:
		return Answer{Code: CodeServerUnavailable}, nil
	}
	// One byte more than an answer may have tells that it is too long.
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	// What was read decides; a failure to close changes nothing about it.
	_ = response.Body.Close()
	if readErr != nil {
		return Answer{Code: CodeServerUnavailable}, nil
	}
	return ParseAnswer(response.StatusCode, response.Header, body, p), nil
}
