package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
)

// The codes of sync alone (docs/ACCEPTANCE.md section 9.2), which marks the
// program interface provisional.
const (
	serverUntrusted   wire.Code = "SERVER_UNTRUSTED"
	serverUnavailable wire.Code = "SERVER_UNAVAILABLE"
	badResponse       wire.Code = "BAD_RESPONSE"
)

const (
	receiptsPath = "/v1/receipts"
	// exchangeTimeout bounds the whole request and answer (provisional,
	// docs/requests/T-100.md).
	exchangeTimeout = 5 * time.Minute
)

// maxListed is the most elements kept of each list of the line. The shortest
// element is 24 bytes, so this many of one list already make a line of
// maxLine bytes or more, which answer refuses whatever else it holds: an element
// past it could change only what the fault's message says nothing of. Without
// the bound, an answer of millions of refused elements costs a place for each
// (docs/requests/T-100.md section 3).
const maxListed = maxLine/24 + 1

// synced is the line of a sync that judged the receipts it was served.
type synced struct {
	// Accepted lists the receipts this run recorded; one that was recorded
	// already is not listed again (provisional, docs/requests/T-100.md).
	Accepted []acceptedReceipt `json:"accepted"`
	Refused  []refusedReceipt  `json:"refused"`
}

type acceptedReceipt struct {
	Position   int    `json:"position"`
	TransferID string `json:"transfer_id"`
	Collection string `json:"collection"`
	Outcome    string `json:"outcome"`
}

type refusedReceipt struct {
	Position int       `json:"position"`
	Code     wire.Code `json:"code"`
}

// exitStatus is 3 if any receipt was refused.
func (s synced) exitStatus() int {
	if len(s.Refused) > 0 {
		return exitRefused
	}
	return exitDone
}

// syncReceipts asks HIGH-DROP for its receipts once, judges each and records
// those that pass. Its checks of the whole run, in order, and each of which
// changes nothing:
//
//	CONFIG_INVALID      a GODEBUG setting that can change TLS, the appliance
//	                    file, the URL, a certificate or key file
//	STATE_UNAVAILABLE   --state is not an existing directory
//	STATE_INVALID       a record or a receipt in the state does not verify
//	                    (provisional, docs/requests/T-100.md)
//	SERVER_UNTRUSTED    the server's certificate; nothing of a request is sent
//	SERVER_UNAVAILABLE  no complete answer
//	BAD_RESPONSE        the answer is not the one of the interface
//
// The first three open no connection. The drop is HIGH-DROP, by this program's
// own route: it is never taken from the URL, a file or an answer.
func syncReceipts(a syncArgs, env environment) (any, error) {
	if err := mtls.CheckProcess(); err != nil {
		return nil, invalidConfig("%v", err)
	}
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	if env.connect == nil {
		return nil, errors.New("sync: no way to reach the drop")
	}
	high, err := env.connect(a)
	if err != nil {
		return nil, err
	}
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	_, ledger, err := state.accounts(config)
	if err != nil {
		return nil, err
	}
	list, err := fetchReceipts(high)
	if err != nil {
		return nil, err
	}
	line := synced{Accepted: []acceptedReceipt{}, Refused: []refusedReceipt{}}
	err = ledger.RecordEach(list, func(position int, v audit.Verdict) {
		switch {
		case v.Refused != "":
			if len(line.Refused) < maxListed {
				line.Refused = append(line.Refused, refusedReceipt{Position: position, Code: v.Refused})
			}
		case v.New:
			if len(line.Accepted) < maxListed {
				line.Accepted = append(line.Accepted, acceptedReceipt{
					Position:   position,
					TransferID: v.Receipt.TransferID.String(),
					Collection: v.Receipt.Collection,
					Outcome:    v.Receipt.Outcome,
				})
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("sync: %w", err)
	}
	return line, nil
}

// drop is what sync asks: the *mtls.Client of HIGH-DROP, which makes every
// check of the server before it sends a byte of a request. Tests put another in
// its place.
type drop interface {
	URL() string
	Do(*http.Request) (*http.Response, error)
}

// highDrop makes the client of HIGH-DROP from the URL and the four files. Every
// failure is CONFIG_INVALID. It opens no connection.
func highDrop(a syncArgs) (drop, error) {
	var files mtls.ClientFiles
	for _, f := range []struct {
		flag, path string
		into       *[]byte
	}{
		{"--server-ca", a.serverCA, &files.ServerCA},
		{"--server-cert", a.serverCert, &files.ServerCert},
		{"--client-cert", a.clientCert, &files.ClientCert},
		{"--client-key", a.clientKey, &files.ClientKey},
	} {
		data, err := fileio.ReadCut(f.path, crypto.ParserCeiling)
		if err != nil {
			return nil, invalidConfig("the file of %s cannot be read: %v", f.flag, err)
		}
		*f.into = data
	}
	client, err := mtls.NewClient(a.highDrop, mtls.HighDropName, files)
	if err != nil {
		return nil, invalidConfig("%v", err)
	}
	return client, nil
}

// fetchReceipts makes the one request of a sync and returns the envelopes of the
// answer, unverified.
func fetchReceipts(high drop) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), exchangeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, high.URL()+receiptsPath, nil)
	if err != nil {
		return nil, fmt.Errorf("sync: %w", err)
	}
	response, err := high.Do(request)
	if errors.Is(err, mtls.ErrPeerUntrusted) {
		return nil, refuse(serverUntrusted, "%v", err)
	}
	if err != nil {
		return nil, refuse(serverUnavailable, "%v", err)
	}
	defer func() {
		// The answer has been judged by what was read of it; closing adds
		// nothing to that.
		_ = response.Body.Close()
	}()
	if response.StatusCode != http.StatusOK {
		return nil, refuse(badResponse, "status %d", response.StatusCode)
	}
	if types := response.Header.Values("Content-Type"); len(types) != 1 || types[0] != "application/json" {
		return nil, refuse(badResponse, "the answer is not application/json")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, audit.MaxListBytes+1))
	if err != nil {
		return nil, refuse(serverUnavailable, "the answer did not arrive whole: %v", err)
	}
	list, err := audit.ParseList(body)
	if err != nil {
		return nil, refuse(badResponse, "%v", err)
	}
	return list, nil
}
