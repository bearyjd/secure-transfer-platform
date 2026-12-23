// Package acceptance holds the acceptance tests: one Test_AT_NN function for
// each acceptance id, written before the code it judges (docs/PROCESS.md
// section 2).
//
// The contract between these tests and the code under test is
// docs/ACCEPTANCE.md. The tests judge that code from outside: they build it
// with go build, run it as a separate program, and check its answers, the files
// it writes and its network calls over loopback. Nothing here imports it.
//
// Each Test_AT_NN builds its program and hands it to a body, atNN. The
// self-tests, named TestSelfATNN, run the same body against fake programs under
// fake/ and show that it passes a correct one and fails wrong ones. Where a body
// is long, a wrong program is run against the part of it that has to find the
// fault. A Test_AT_NN fails until the task that owns its id lands; a self-test
// needs no implementation.
//
// The tests of export (AT-31) run the receiver and ask its export command; the
// tests of the opener (AT-32 and AT-33) have SOURCE make real packages, sign
// the receipts themselves and run the opener. docs/requests/T-150.md lists what
// is provisional in both, which is all of sections 12 and 13.
//
// Every run of SOURCE, the gateway, the receiver, promotion or CONTROL fails if
// one of its streams holds the whole of a secret of section 2.3. The benches
// register the secrets as they make them, in judge.Program.Secrets.
//
// The packages below this one are helpers: judge runs programs under the common
// rules and searches their streams, records writes the shared records, contract
// reads and verifies them, netkit makes the test certificates and plays the other end of a connection,
// cdssim builds and runs the real clapet-sim, agehead reads the header of a
// ciphertext, ageopen opens one with a key the test made and leak looks for what a program left in clear. Those under fake/
// are the self-tests' programs, each breaking the contract in one chosen way
// when it is started under a name that says so, and what they share, fake/kit.
//
// Several things these tests assert are provisional choices that a person has
// not confirmed; docs/ACCEPTANCE.md marks them and docs/requests/T-004.md,
// T-005.md, T-006.md, T-040.md, T-041.md and T-042.md list them. The whole of
// the SOURCE program's interface (section 10) is provisional.
package acceptance
