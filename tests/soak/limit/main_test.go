package main

import (
	"slices"
	"testing"
)

func TestSplit(t *testing.T) {
	rest, limit, program, err := split([]string{"run-once", "--x", "y", limitFlag, "4096", execFlag, "/bin/p"})
	if err != nil || limit != 4096 || program != "/bin/p" || !slices.Equal(rest, []string{"run-once", "--x", "y"}) {
		t.Fatalf("split: %q, %d, %q, %v", rest, limit, program, err)
	}
	for name, args := range map[string][]string{
		"nothing":          nil,
		"no program":       {limitFlag, "1", execFlag, ""},
		"no limit":         {limitFlag, "", execFlag, "/p"},
		"a negative limit": {limitFlag, "-1", execFlag, "/p"},
		"not at the end":   {limitFlag, "1", execFlag, "/p", "more"},
		"other flags":      {execFlag, "/p", limitFlag, "1"},
	} {
		if _, _, _, err := split(args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
