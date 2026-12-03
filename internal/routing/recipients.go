package routing

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// Keys are the recipient keys of an appliance, by level. The zero value holds
// none, so that every route is refused.
//
// Which keys a package is encrypted to is a cryptographic choice that a person
// has to confirm (docs/requests/T-006.md, item 3).
type Keys struct {
	high, low []key
}

// key is one usable recipient key.
type key struct {
	recipient crypto.Recipient
	public    [crypto.PublicKeySize]byte
}

// ReadKeys returns the recipient keys of the appliance's trusted entries of the
// purposes recipient-high and recipient-low. It fails, and returns no keys, if
// internal/crypto does not accept one of them, either when a recipient is made
// from it or when something is encrypted to it, or if one public key is in an
// entry of each level.
//
// The comparison finds one key written twice. It cannot show who holds a key.
func ReadKeys(config appliance.Config) (Keys, error) {
	var keys Keys
	levels := map[[crypto.PublicKeySize]byte]string{}
	for _, entry := range config.Trusted {
		var level crypto.Level
		switch entry.Purpose {
		case appliance.RecipientHigh:
			level = crypto.LevelHigh
		case appliance.RecipientLow:
			level = crypto.LevelLow
		default:
			continue
		}
		if other, ok := levels[entry.PublicKey]; ok && other != entry.Purpose {
			return Keys{}, fmt.Errorf("one public key is a recipient of both levels (%s)", entry.ApplianceID)
		}
		levels[entry.PublicKey] = entry.Purpose
		recipient, err := crypto.NewRecipient(entry.Purpose, entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return Keys{}, fmt.Errorf("a recipient key of %s: %w", entry.ApplianceID, err)
		}
		// Some keys are refused only when something is encrypted to them. One
		// byte is encrypted and thrown away to find those before any content
		// is read.
		if _, err := crypto.Encrypt(level, []byte{0}, []crypto.Recipient{recipient}); err != nil {
			return Keys{}, fmt.Errorf("a recipient key of %s: %w", entry.ApplianceID, err)
		}
		usable := key{recipient: recipient, public: entry.PublicKey}
		if level == crypto.LevelHigh {
			keys.high = append(keys.high, usable)
		} else {
			keys.low = append(keys.low, usable)
		}
	}
	return keys, nil
}

// Selection is whom one package is encrypted to.
type Selection struct {
	// Route is the transfer's route.
	Route authorization.Route
	// Sets are the recipient sets, as the manifest names them: HIGH, LOW, or
	// HIGH and LOW in that order.
	Sets []authorization.Route
	// Recipients are every key of each of those sets.
	Recipients []crypto.Recipient
	// PublicKeys are the raw public keys of the recipients, sorted.
	PublicKeys [][crypto.PublicKeySize]byte
}

// Level is the route as internal/crypto writes it.
func (s Selection) Level() crypto.Level { return crypto.Level(s.Route) }

// Select returns the recipients of a package of the route:
//
//   - HIGH: every HIGH key, and nothing else;
//   - LOW, not promotable: every LOW key;
//   - LOW, promotable: every LOW key and every HIGH key (D-16, provisional).
//
// promotable has no meaning for HIGH and changes nothing there. A level that is
// needed and has no key is refused with NO_RECIPIENT; no level stands in for
// another.
func (k Keys) Select(route authorization.Route, promotable bool) (Selection, error) {
	type set struct {
		name authorization.Route
		keys []key
	}
	var sets []set
	switch {
	case route == authorization.High:
		sets = []set{{authorization.High, k.high}}
	case route == authorization.Low && promotable:
		sets = []set{{authorization.High, k.high}, {authorization.Low, k.low}}
	case route == authorization.Low:
		sets = []set{{authorization.Low, k.low}}
	default:
		return Selection{}, fmt.Errorf("select recipients: %w", errRoute)
	}
	s := Selection{Route: route}
	for _, level := range sets {
		if len(level.keys) == 0 {
			return Selection{}, wire.Refusef(NoRecipient, "no recipient key of the level %s", level.name)
		}
		s.Sets = append(s.Sets, level.name)
		for _, usable := range level.keys {
			s.Recipients = append(s.Recipients, usable.recipient)
			s.PublicKeys = append(s.PublicKeys, usable.public)
		}
	}
	if len(s.Recipients) > crypto.MaxRecipients {
		return Selection{}, fmt.Errorf("select recipients: %d keys, at most %d", len(s.Recipients), crypto.MaxRecipients)
	}
	slices.SortFunc(s.PublicKeys, func(a, b [crypto.PublicKeySize]byte) int { return bytes.Compare(a[:], b[:]) })
	return s, nil
}
