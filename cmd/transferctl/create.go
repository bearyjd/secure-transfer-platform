package main

import (
	"fmt"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

// synthetic is the provenance of every authorization this program makes. No
// flag changes it, so none of them describes real data.
func synthetic(when uint64) provenance.Provenance {
	return provenance.Provenance{
		Who:   "synthetic collector",
		What:  "synthetic test data",
		When:  when,
		Where: "development environment",
		Why:   "synthetic test",
	}
}

// longestLifetime is the longest a time.Duration holds, in seconds.
const longestLifetime = uint64(1<<63-1) / uint64(time.Second)

// authorizationCreate signs a synthetic test authorization with a CONTROL's own
// key, for a development or test appliance only. CONTROL's state does not record
// it, so CONTROL does not know the transfer and accepts no receipt for it.
func authorizationCreate(values map[string]string, env environment) (any, error) {
	now, _, err := clockOf(values, env)
	if err != nil {
		return nil, err
	}
	config, _, err := loadAppliance(values[flagAppliance])
	if err != nil {
		return nil, err
	}
	if config.Role != appliance.Control {
		return nil, refuse(configInvalid, "the appliance is not a CONTROL")
	}
	if config.Environment == appliance.Production {
		return nil, refuse(productionRefused, "no synthetic authorization is signed with a production appliance's key")
	}
	key, _, err := loadSigningKey(values["--signing-key"], config, appliance.AuthorizationSigning)
	if err != nil {
		return nil, err
	}
	route := authorization.Route(values["--route"])
	if route != authorization.High && route != authorization.Low {
		return nil, refuse(badRoute, "--route is HIGH or LOW")
	}
	at := now()
	issued := at.Unix()
	if issued < 0 || issued > wire.MaxTime {
		return nil, fmt.Errorf("the clock is outside the contract's range")
	}
	seconds, ok := decimal(values["--valid-for"], 1, min(longestLifetime, uint64(wire.MaxTime-issued)))
	if !ok {
		return nil, refuse(badValidity, "--valid-for is a whole number of seconds, at least 1, that ends in range")
	}
	out := values["--out"]
	if err := checkNewPath(out); err != nil {
		return nil, err
	}
	a, err := authorization.New(authorization.Request{
		Issuer:     config.ApplianceID,
		Route:      route,
		Provenance: synthetic(uint64(issued)),
		Lifetime:   time.Duration(seconds) * time.Second, //nolint:gosec // At most longestLifetime.
	}, at, env.random)
	if err != nil {
		return nil, fmt.Errorf("create: %w", err)
	}
	envelope, err := authorization.Sign(a, key)
	if err != nil {
		return nil, fmt.Errorf("create: %w", err)
	}
	// Nothing is written that would not verify under the key that signed it.
	issuers, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: config.ApplianceID, Key: key.VerifyKey()}})
	if err != nil {
		return nil, fmt.Errorf("create: %w", err)
	}
	record, err := authorization.VerifyRecord(envelope, issuers)
	if err != nil {
		// A fault of this program's, not a refusal of the caller's input.
		return nil, fmt.Errorf("create: the signed record does not verify: %v", err) //nolint:errorlint // Its code is not the answer.
	}
	if err := writeNewFile(out, envelope); err != nil {
		return nil, err
	}
	return authorizationLine(record), nil
}
