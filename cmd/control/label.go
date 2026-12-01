package main

import (
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/printer"
)

// The codes of label alone (provisional, docs/requests/T-060.md).
const (
	productionLabelRefused wire.Code = "PRODUCTION_LABEL_REFUSED"
	stateInvalid           wire.Code = "STATE_INVALID"
)

// drawn is the line of a label that was drawn. It says nothing about printing:
// nothing is printed.
type drawn struct {
	TransferID  string `json:"transfer_id"`
	Route       string `json:"route"`
	ExpiresAt   uint64 `json:"expires_at"`
	WidthDots   int    `json:"width_dots"`
	HeightDots  int    `json:"height_dots"`
	DotsPerInch int    `json:"dots_per_inch"`
}

// label draws the label of a recorded authorization as a new PNG file. It
// changes nothing in the state directory, so it can be repeated. Its checks, in
// order (provisional):
//
//	CONFIG_INVALID            the appliance file
//	TEST_CLOCK_REFUSED        --now on a production appliance
//	PRODUCTION_LABEL_REFUSED  any production appliance: the only label of
//	                          contract version 1 shows the five Ws to whoever
//	                          scans it, for synthetic data only (D-13, open)
//	STATE_UNAVAILABLE         --state is not an existing directory
//	UNKNOWN_TRANSFER          --transfer-id has no record
//	STATE_INVALID             the record does not verify as this appliance's
//	                          authorization of that transfer
//	NOT_YET_VALID, EXPIRED    the authorization is outside its window
//	OUTPUT_EXISTS             --out names something
func label(a labelArgs, env environment) (any, error) {
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	clock, err := config.clock(a.now, env.now)
	if err != nil {
		return nil, err
	}
	if config.environment == appliance.Production {
		return nil, refuse(productionLabelRefused, "there is no label for a production appliance (D-13 is open)")
	}
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	id, ok := parseTransferID(a.transferID)
	if !ok {
		return nil, refuse(unknownTransfer, "--transfer-id is not a transfer id")
	}
	envelope, err := state.load(id)
	if err != nil {
		return nil, err
	}
	made, err := printer.Render(envelope, config.issuers)
	if err != nil {
		if _, refused := wire.CodeOf(err); refused {
			return nil, refuse(stateInvalid, "the record does not verify: %v", err)
		}
		return nil, err
	}
	record := made.Record()
	if record.TransferID != id {
		return nil, refuse(stateInvalid, "the record is that of another transfer")
	}
	if err := authorization.CheckWindow(record.Authorization, clock()); err != nil {
		code, refused := wire.CodeOf(err)
		if !refused {
			return nil, fmt.Errorf("label: %w", err)
		}
		return nil, refuse(code, "no label is drawn outside the authorization's window")
	}
	if err := checkNewFile(a.out); err != nil {
		return nil, err
	}
	file, err := made.PNG()
	if err != nil {
		return nil, err
	}
	picture := made.Image()
	if picture == nil {
		return nil, errors.New("label: no picture was drawn")
	}
	out, err := createFile(a.out)
	if err != nil {
		return nil, err
	}
	if err := out.finish(file); err != nil {
		return nil, fmt.Errorf("label: %w", err)
	}
	return drawn{
		TransferID:  id.String(),
		Route:       string(record.Route),
		ExpiresAt:   record.ExpiresAt,
		WidthDots:   picture.Bounds().Dx(),
		HeightDots:  picture.Bounds().Dy(),
		DotsPerInch: printer.DotsPerInch,
	}, nil
}
