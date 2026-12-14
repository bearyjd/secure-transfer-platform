package main

import (
	"slices"
	"strconv"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// flagSet names the flags of a subcommand. paths are those whose value names a
// file or directory; they are required as well and may not be empty.
type flagSet struct {
	paths, required, optional []string
}

// parseFlags accepts flags as two arguments each, "--name value", in any order
// and none twice, every required one given. The value is the next argument,
// whatever it looks like. Errors do not repeat a value.
func parseFlags(args []string, flags flagSet) (map[string]string, error) {
	if len(args)%2 != 0 {
		return nil, badUsage("flags come with their values, as two arguments each")
	}
	known := slices.Concat(flags.paths, flags.required, flags.optional)
	values := map[string]string{}
	for ; len(args) >= 2; args = args[2:] {
		name, value := args[0], args[1]
		if !slices.Contains(known, name) {
			return nil, badUsage("an unknown flag")
		}
		if _, twice := values[name]; twice {
			return nil, badUsage(name + " is given twice")
		}
		values[name] = value
	}
	for _, name := range slices.Concat(flags.paths, flags.required) {
		if _, given := values[name]; !given {
			return nil, badUsage(name + " is required")
		}
	}
	for _, name := range flags.paths {
		if values[name] == "" {
			return nil, badUsage(name + " names nothing")
		}
	}
	return values, nil
}

// issueArgs are the flags of issue. operator and now are nil where the flag is
// not given. route, validFor and operator are as written: checking them is part
// of issue, in its order.
type issueArgs struct {
	appliance, signingKey, state, provenance, out string
	route, validFor                               string
	operator                                      *string
	now                                           *time.Time
}

func parseIssue(args []string) (issueArgs, error) {
	values, err := parseFlags(args, flagSet{
		paths:    []string{"--appliance", "--signing-key", "--state", "--provenance", "--out"},
		required: []string{"--route", "--valid-for"},
		optional: []string{"--operator", "--now"},
	})
	if err != nil {
		return issueArgs{}, err
	}
	a := issueArgs{
		appliance:  values["--appliance"],
		signingKey: values["--signing-key"],
		state:      values["--state"],
		provenance: values["--provenance"],
		out:        values["--out"],
		route:      values["--route"],
		validFor:   values["--valid-for"],
	}
	if operator, given := values["--operator"]; given {
		a.operator = &operator
	}
	a.now, err = parseNow(values)
	if err != nil {
		return issueArgs{}, err
	}
	return a, nil
}

// labelArgs are the flags of label.
type labelArgs struct {
	appliance, state, out string
	transferID            string
	now                   *time.Time
}

func parseLabel(args []string) (labelArgs, error) {
	values, err := parseFlags(args, flagSet{
		paths:    []string{"--appliance", "--state", "--out"},
		required: []string{"--transfer-id"},
		optional: []string{"--now"},
	})
	if err != nil {
		return labelArgs{}, err
	}
	now, err := parseNow(values)
	if err != nil {
		return labelArgs{}, err
	}
	return labelArgs{
		appliance:  values["--appliance"],
		state:      values["--state"],
		out:        values["--out"],
		transferID: values["--transfer-id"],
		now:        now,
	}, nil
}

// syncArgs are the flags of sync. highDrop is as written: reading the URL is
// part of sync's checks.
type syncArgs struct {
	appliance, state, highDrop                  string
	serverCA, serverCert, clientCert, clientKey string
}

func parseSync(args []string) (syncArgs, error) {
	values, err := parseFlags(args, flagSet{
		paths: []string{
			"--appliance", "--state", "--server-ca", "--server-cert", "--client-cert", "--client-key",
		},
		required: []string{"--high-drop"},
	})
	if err != nil {
		return syncArgs{}, err
	}
	return syncArgs{
		appliance:  values["--appliance"],
		state:      values["--state"],
		highDrop:   values["--high-drop"],
		serverCA:   values["--server-ca"],
		serverCert: values["--server-cert"],
		clientCert: values["--client-cert"],
		clientKey:  values["--client-key"],
	}, nil
}

// statusArgs are the flags of status.
type statusArgs struct {
	appliance, state string
}

func parseStatus(args []string) (statusArgs, error) {
	values, err := parseFlags(args, flagSet{paths: []string{"--appliance", "--state"}})
	if err != nil {
		return statusArgs{}, err
	}
	return statusArgs{appliance: values["--appliance"], state: values["--state"]}, nil
}

// importArgs are the flags of import.
type importArgs struct {
	appliance, state, inbox string
}

func parseImport(args []string) (importArgs, error) {
	values, err := parseFlags(args, flagSet{paths: []string{"--appliance", "--state", "--inbox"}})
	if err != nil {
		return importArgs{}, err
	}
	return importArgs{appliance: values["--appliance"], state: values["--state"], inbox: values["--inbox"]}, nil
}

// retireArgs are the flags of retire.
type retireArgs struct {
	appliance, state, inbox, archive string
}

func parseRetire(args []string) (retireArgs, error) {
	values, err := parseFlags(args, flagSet{paths: []string{"--appliance", "--state", "--inbox", "--archive"}})
	if err != nil {
		return retireArgs{}, err
	}
	return retireArgs{
		appliance: values["--appliance"], state: values["--state"],
		inbox: values["--inbox"], archive: values["--archive"],
	}, nil
}

// parseNow reads --now: nil where it is not given, and a usage error where it
// is not a time of the contract in plain decimal.
func parseNow(values map[string]string) (*time.Time, error) {
	value, given := values["--now"]
	if !given {
		return nil, nil
	}
	seconds, ok := plainDecimal(value)
	if !ok || seconds > wire.MaxTime {
		return nil, badUsage("--now is not seconds since 1970 in plain decimal")
	}
	now := time.Unix(int64(seconds), 0)
	return &now, nil
}

// plainDecimal reads a number written with ASCII digits only: no sign, space or
// leading zero (zero itself is "0").
func plainDecimal(value string) (uint64, bool) {
	n, err := strconv.ParseUint(value, 10, 64)
	// Formatting the number again leaves no leading zero.
	if err != nil || strconv.FormatUint(n, 10) != value {
		return 0, false
	}
	return n, true
}
