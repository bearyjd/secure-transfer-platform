package netkit_test

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// fails runs a body that must fail and returns what it said.
func fails(t testing.TB, body func(testing.TB)) string {
	t.Helper()
	verdict := judge.Record(t, body)
	if !verdict.Failed {
		t.Errorf("it passes")
	}
	return verdict.Text()
}
