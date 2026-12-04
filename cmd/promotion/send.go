package main

// One attempt to give HIGH-DROP a bundle, and what its answer means
// (docs/ACCEPTANCE.md section 8.4).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

// sender sends a request to the one HIGH-DROP. *mtls.Client is the only one the
// program uses.
type sender interface {
	URL() string
	Do(*http.Request) (*http.Response, error)
}

// promotionPath is HIGH-DROP's endpoint for the promotion identity, and the one
// path this program asks for.
const promotionPath = "/v1/ingest/promotion"

// The codes of a transfer that stays queued.
const (
	codeServerUntrusted   = "SERVER_UNTRUSTED"
	codeServerUnavailable = "SERVER_UNAVAILABLE"
	codeNotAcknowledged   = "NOT_ACKNOWLEDGED"
)

// maxAnswer is the length of the longest answer to an upload.
const maxAnswer = 4096

// The time one attempt may take: a base, and a second for each slice of the
// bundle. Both are PROVISIONAL (docs/requests/T-090.md).
const (
	attemptBase  = 30 * time.Second
	attemptSlice = 256 << 10
)

func attemptTimeout(size int) time.Duration {
	return attemptBase + time.Duration(size/attemptSlice)*time.Second
}

// attempt sends the bundle once. An empty code says that HIGH-DROP answered
// exactly that it took the bundle; otherwise the code says why the transfer
// stays queued. The error is a fault of this program, not of the network or of
// HIGH-DROP.
func (c config) attempt(ctx context.Context, body []byte, id, digest string) (code string, err error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout(len(body)))
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.sender.URL()+promotionPath,
		bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("make the request: %w", err)
	}
	request.Header.Set("Content-Type", "application/cbor")
	response, err := c.sender.Do(request)
	switch {
	case errors.Is(err, mtls.ErrPeerUntrusted):
		return codeServerUntrusted, nil
	case errors.Is(err, mtls.ErrRequest):
		return "", fmt.Errorf("send: %w", err)
	case err != nil:
		return codeServerUnavailable, nil
	}
	// One byte more than an answer may have tells that it is too long.
	reply, readErr := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	// What was read decides; a failure to close changes nothing about it.
	_ = response.Body.Close()
	if readErr != nil {
		return codeServerUnavailable, nil
	}
	if !acknowledges(response.StatusCode, response.Header, reply, id, digest) {
		return codeNotAcknowledged, nil
	}
	return "", nil
}

// acknowledges reports whether an answer is the one that says HIGH-DROP took the
// bundle of this transfer: status 200, the one content type application/json
// with no parameter, no content encoding, and a body of at most 4096 bytes that
// is exactly result RECEIVED and the transfer_id and package_digest of what was
// sent. It is not a receipt.
func acknowledges(status int, header http.Header, body []byte, id, digest string) bool {
	if status != http.StatusOK || id == "" || digest == "" || len(body) > maxAnswer ||
		!slices.Equal(header.Values("Content-Type"), []string{"application/json"}) ||
		len(header.Values("Content-Encoding")) != 0 {
		return false
	}
	members, ok := stringObject(body)
	return ok && len(members) == 3 && members["result"] == "RECEIVED" &&
		members["transfer_id"] == id && members["package_digest"] == digest
}

// stringObject reads a body that is exactly one JSON object whose members are
// all strings, none given twice.
func stringObject(body []byte) (map[string]string, bool) {
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	members := map[string]string{}
	for d.More() {
		name, ok := stringToken(d)
		if !ok {
			return nil, false
		}
		value, ok := stringToken(d)
		if _, twice := members[name]; !ok || twice {
			return nil, false
		}
		members[name] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return members, true
}

func stringToken(d *json.Decoder) (string, bool) {
	token, err := d.Token()
	if err != nil {
		return "", false
	}
	s, ok := token.(string)
	return s, ok
}
