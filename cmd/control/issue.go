package main

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
)

// The codes of issue (docs/ACCEPTANCE.md section 9.1), which marks the program
// interface provisional.
const (
	badRoute      wire.Code = "BAD_ROUTE"
	badValidity   wire.Code = "BAD_VALIDITY"
	badProvenance wire.Code = "BAD_PROVENANCE"
	badOperator   wire.Code = "BAD_OPERATOR"
)

// issued is the line of an accepted issue. It carries no provenance.
type issued struct {
	TransferID          string `json:"transfer_id"`
	Route               string `json:"route"`
	IssuedAt            uint64 `json:"issued_at"`
	ExpiresAt           uint64 `json:"expires_at"`
	AuthorizationDigest string `json:"authorization_digest"`
}

// issue runs the checks of docs/ACCEPTANCE.md section 9.1 in their order, then
// makes the authorization, signs it, records it and writes it to --out. A
// refusal changes nothing.
//
// The record is put on storage before --out gets a byte, so that no
// authorization leaves this program unrecorded. A run that fails after the
// record was made leaves it: CONTROL then knows of an authorization that was
// not handed out, never the other way round.
//
// No release policy is applied (D-13 is open), and there is no longest
// validity: that is SOURCE policy.
func issue(a issueArgs, env environment) (any, error) {
	// 1: the appliance and its signing key.
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	key, err := loadSigningKey(a.signingKey, config)
	if err != nil {
		return nil, err
	}
	// 2: the clock.
	clock, err := config.clock(a.now, env.now)
	if err != nil {
		return nil, err
	}
	// 3: the state directory.
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	// 4: the route, exactly as written.
	route := authorization.Route(a.route)
	if route != authorization.High && route != authorization.Low {
		return nil, refuse(badRoute, "--route is neither HIGH nor LOW")
	}
	// 5: the validity. The clock is read once.
	now := clock()
	seconds := now.Unix()
	if seconds < 0 {
		return nil, errors.New("issue: the clock is before 1970")
	}
	issuedAt := uint64(seconds)
	validFor, ok := plainDecimal(a.validFor)
	if !ok || validFor < 1 || issuedAt > wire.MaxTime || validFor > wire.MaxTime-issuedAt {
		return nil, refuse(badValidity, "--valid-for is not seconds, at least 1, that end by the contract's largest time")
	}
	// 6: the five Ws.
	data, err := fileio.ReadCut(a.provenance, provenanceLimit)
	if err != nil {
		return nil, fmt.Errorf("issue: read the provenance file: %w", err)
	}
	five, err := parseProvenance(data)
	if err != nil {
		return nil, refuse(badProvenance, "%v", err)
	}
	// 7: the operator.
	operator := ""
	if a.operator != nil {
		if !wire.ValidOperatorID(*a.operator) {
			return nil, refuse(badOperator, "--operator is not an operator-id")
		}
		operator = *a.operator
	}
	// 8: the output.
	if err := checkNewFile(a.out); err != nil {
		return nil, err
	}

	id, err := authorization.NewTransferID(now, env.random)
	if err != nil {
		return nil, fmt.Errorf("issue: nothing was issued: %w", err)
	}
	made := authorization.Authorization{
		TransferID: id,
		Issuer:     config.applianceID,
		IssuedAt:   issuedAt,
		ExpiresAt:  issuedAt + validFor,
		Route:      route,
		Provenance: five,
		Operator:   operator,
	}
	envelope, err := authorization.Sign(made, key)
	if err != nil {
		return nil, fmt.Errorf("issue: %w", err)
	}
	// What is handed out verifies as this appliance's and says what was asked.
	verified, err := authorization.VerifyRecord(envelope, config.issuers)
	if err != nil {
		return nil, fmt.Errorf("issue: the signed record does not verify: %w", err)
	}
	if verified.Authorization != made {
		return nil, errors.New("issue: the signed record does not say what was asked")
	}

	out, err := createFile(a.out)
	if err != nil {
		return nil, err
	}
	if err := state.record(id, envelope); err != nil {
		return nil, errors.Join(fmt.Errorf("issue: %w", err), out.abandon())
	}
	if err := out.finish(envelope); err != nil {
		return nil, fmt.Errorf("issue: transfer %s is recorded and was not handed out: %w", id, err)
	}
	return issued{
		TransferID:          id.String(),
		Route:               string(route),
		IssuedAt:            made.IssuedAt,
		ExpiresAt:           made.ExpiresAt,
		AuthorizationDigest: hex.EncodeToString(verified.Digest[:]),
	}, nil
}
