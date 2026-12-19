// Package multihost holds the acceptance tests of roles that run on separate
// loopback addresses (docs/MULTIHOST.md), task T-266.
//
// Each drop listens on an address of its own in 127.0.0.0/8, which Linux
// answers without a configured interface and without privilege, and the
// addresses and ports the programs use are those that the real loader,
// deploy/hosts/topology.py, prints for a topology file the test writes. Every
// program is the real one, built as docs/ACCEPTANCE.md section 2.1 says and run
// from outside; the loader is run with python3. Certificates and keys are made in each run with the
// standard library's cryptography, as AGENTS.md allows under tests/acceptance/.
//
// The tests are written from docs/MULTIHOST.md and docs/ACCEPTANCE.md, not from
// the code of deploy/, which they run only as the loader. What they cover is the network legs: the two gateways to
// their drops and CONTROL to HIGH-DROP, each with pinned mutual TLS. The spool
// leg from SOURCE through the CDS to the gateways stays on one host. Nothing here
// opens a connection outside loopback, and nothing is called delivered unless a
// signed receipt, imported by CONTROL, shows the transfer RECONCILED.
//
// docs/MULTIHOST.md is provisional, and so is every choice these tests rest on.
package multihost
