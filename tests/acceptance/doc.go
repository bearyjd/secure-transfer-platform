// Package acceptance holds the acceptance tests: one Test_AT_NN function for
// each acceptance id, written before the code it judges (docs/PROCESS.md
// section 2).
//
// The contract between these tests and the code under test is
// docs/ACCEPTANCE.md. The tests judge that code from outside: they build it
// with go build, run it as a separate program, and check its answers and the
// files it writes. Nothing here imports it.
//
// Each Test_AT_NN builds its program and hands it to a body, atNN. The
// self-tests, named TestSelfATNN, run the same body against fake programs under
// fake/ and show that it passes a correct one and fails wrong ones. A
// Test_AT_NN fails until the task that owns its id lands; a self-test needs no
// implementation.
//
// The packages below this one are helpers: judge runs programs under the common
// rules, records writes the shared records, cdssim builds and runs the real
// clapet-sim. Those under fake/ are the self-tests' programs, each breaking the
// contract in one chosen way when it is started under a name that says so.
//
// Several things these tests assert are provisional choices that a person has
// not confirmed; docs/ACCEPTANCE.md marks them and docs/requests/T-004.md and
// docs/requests/T-040.md list them.
package acceptance
