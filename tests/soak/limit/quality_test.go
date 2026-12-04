package main

import (
	"strings"
	"testing"
)

// run stops, with the reason, before it changes this process, when its
// arguments are wrong.
func TestRunRefusesBadArguments(t *testing.T) {
	for name, args := range map[string][]string{
		"a limit that is no number": {limitFlag, "x", execFlag, "p"},
		"no flags":                  {"p"},
	} {
		if err := run(args); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
