package main

import (
	"errors"
	"testing"
)

// A refusal and a rejection name their code and keep their cause.
func TestRefusalsNameTheirCodeAndKeepTheirCause(t *testing.T) {
	cause := errors.New("synthetic cause")
	refused := &refusal{code: "SOME_CODE", cause: cause}
	if got := refused.Error(); got != "SOME_CODE: synthetic cause" {
		t.Errorf("refusal: %q", got)
	}
	if !errors.Is(refused, cause) {
		t.Error("the refusal's cause is not reachable")
	}
	rejection := &rejected{code: "BAD_BUNDLE", cause: cause}
	if got := rejection.Error(); got != "BAD_BUNDLE: synthetic cause" {
		t.Errorf("rejection: %q", got)
	}
	if !errors.Is(rejection, cause) {
		t.Error("the rejection's cause is not reachable")
	}
}
