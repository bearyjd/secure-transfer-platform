package cds

import (
	"strconv"
	"strings"
)

// MaxPackageSizeCeiling is the highest package size limit there is: the parser
// ceiling of the contract (schemas/common.cddl, parser-ceiling), 64 MiB. It is
// not the configured limit, which the caller gives and which may be lower.
const MaxPackageSizeCeiling uint64 = 67108864

// packageSuffix ends the name of every package in a spool.
const packageSuffix = ".pkg"

// Route is the route of a transfer. It names the flow of the device.
type Route string

// The two routes. There is no other, and none is a default.
const (
	RouteHigh Route = "HIGH"
	RouteLow  Route = "LOW"
)

// flow returns the name of the route's flow directory
// (docs/CDS-INTEGRATION.md), and false for what is no route.
func (r Route) flow() (string, bool) {
	switch r {
	case RouteHigh:
		return "route-high", true
	case RouteLow:
		return "route-low", true
	default:
		return "", false
	}
}

// other returns the route that r, one of the two, is not.
func (r Route) other() Route {
	if r == RouteHigh {
		return RouteLow
	}
	return RouteHigh
}

// ParseRoute accepts exactly "HIGH" or "LOW". Anything else is refused with
// BAD_ROUTE: nothing is trimmed, folded or guessed.
func ParseRoute(text string) (Route, error) {
	r := Route(text)
	if _, ok := r.flow(); !ok {
		return "", refuse(CodeBadRoute, "not a route")
	}
	return r, nil
}

// ParseTransferID accepts the 36-character lowercase text form of a UUIDv7 and
// returns it. Anything else is refused with BAD_TRANSFER_ID. A value it accepts
// is safe as part of a file name.
func ParseTransferID(text string) (string, error) {
	if !isTransferID(text) {
		return "", refuse(CodeBadTransferID, "not the lowercase text form of a UUIDv7")
	}
	return text, nil
}

// isTransferID reports whether text is groups of 8, 4, 4, 4 and 12 lowercase
// hexadecimal digits joined by "-", the third group starting "7" and the fourth
// "8", "9", "a" or "b".
func isTransferID(text string) bool {
	if len(text) != 36 {
		return false
	}
	for i := range len(text) {
		c := text[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '7' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// ParsePackageName accepts a spool entry name of the form <transfer id>.pkg and
// returns the transfer id. Anything else is refused with BAD_NAME.
func ParsePackageName(name string) (string, error) {
	id, ok := strings.CutSuffix(name, packageSuffix)
	if !ok || !isTransferID(id) {
		return "", refuse(CodeBadName, "not <transfer id>.pkg")
	}
	return id, nil
}

// ParseMaxPackageSize reads a configured size limit written in plain decimal:
// ASCII digits only, with no sign, space, prefix, separator or leading zero,
// from 1 to MaxPackageSizeCeiling. Anything else, an empty text included, is
// refused with CONFIG_INVALID. There is no default.
func ParseMaxPackageSize(text string) (uint64, error) {
	invalid := refuse(CodeConfigInvalid, "the size limit is not a number from 1 to %d", MaxPackageSizeCeiling)
	if text == "" || text[0] == '0' {
		return 0, invalid
	}
	// ParseUint takes no sign, space, prefix or separator in base 10.
	limit, err := strconv.ParseUint(text, 10, 64)
	if err != nil || !validLimit(limit) {
		return 0, invalid
	}
	return limit, nil
}

func validLimit(limit uint64) bool { return limit >= 1 && limit <= MaxPackageSizeCeiling }

// ignored reports whether a spool entry is a writer's own: its name starts with
// "." (.partial among them) or ends with ".tmp".
func ignored(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp")
}
