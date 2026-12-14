# T-011 mutual TLS wrapper: agent review

> **This is an AGENT review. It is NOT a person's cryptographic review.**
> It was made by three automated reviewers: two Claude lenses (A and B) and a
> third review (C) that combines a Claude lens with an outside Codex critique.
> `docs/requests/T-011.md` says all of `internal/crypto/mtls/` needs a person's
> cryptographic review, and that approving a fix is not approving the code.
> **That review is still required.** Nothing in this document approves,
> certifies or clears the code. Standards are cited from the reviewers'
> memory, not looked up; where a reviewer was unsure of a section number, this
> document says so.

Status of every finding below: **OPEN**. No finding has been fixed by this
document. Fixing any of them needs a task that lists the path and, where the
table says so, a decision or a contract change.

## 1. Scope and commit reviewed

- Reviewed: `internal/crypto/mtls/` (`mtls.go`, `client.go`, `server.go`) and
  `internal/crypto/random.go`, as merged by PR #52 (T-011, provisional).
- Commit reviewed: `f001d56ba7091acf8971599beb7d0c04670360e6` (`origin/main`
  when the three reviews were made). This revision re-checked what follows on
  `129feae63783ece11ae50122d83fd8283c407771` (`origin/main` when it was
  written). `git diff f001d56 129feae` over `internal/crypto/`,
  `internal/authorization/`, `docs/requests/T-011.md`, `docs/ACCEPTANCE.md`,
  `docs/THREAT-MODEL.md`, `docs/ARCHITECTURE.md` and `docs/DECISIONS.md` is
  empty, so the file and line citations below hold at both commits. A later
  `main` may differ: every "unchanged", "merged" and line number here is true of
  those two commits only, and the findings are not re-checked against anything
  newer.
- Contract read alongside: `docs/requests/T-011.md`, `docs/ACCEPTANCE.md`
  section 5, `docs/THREAT-MODEL.md` (TM-30, TM-37), `docs/ARCHITECTURE.md`.
- Callers: when the three reviews were made, `cmd/` did not exist on
  `origin/main`, and the reviewers read the gateway, receiver, promotion and
  control programs on three different unmerged branches. At `129feae`,
  `cmd/gateway`, `cmd/receiver`, `cmd/promotion` and `cmd/control` are merged.
  The author of this revision (an agent, like the reviewers) re-read them for
  the statements about callers (findings 1, 10 and 11, the callers entry of
  section 5) and says in each place whether the finding is confirmed, changed
  or retired. That re-check was by reading and `grep`; nothing in `cmd/` was
  run. Findings about callers concern merged programs but fall outside
  T-011's paths: they belong to the owners of the `cmd` tasks.

## 2. Method

| Reviewer | Lens | What it did |
| --- | --- | --- |
| A | Handshake timeouts, chain verification against the pin, curves and post-quantum key exchange | Ran `go test -race` and `go vet` on the package, then wrote its own tests over real loopback TCP with run-time generated keys (idle-socket load, negotiated parameters, 18 refusal cases on the server, many certificate shapes on the client). Also re-tested the earlier Codex findings against `f001d56` (see section 5): its scratch tests include one for the drop-name binding, the role certificate on the server's key, an empty-EKU authority and a clientAuth-only authority, and one for the request-form refusals and the 101 and 302 answers. Go 1.27.0 from the module cache, not the pinned container. |
| B | Identity and route binding, certificate and key profile, parsing, randomness, callers | Read the three package files and `random.go`; ran its own tests in the pinned image (Go 1.27.4, offline): cross-drop credentials, separate issuers, algorithms and profiles, CA versus leaf, key reuse, PEM strictness, negotiated parameters, name constraints; ran `FuzzNewServer` for 25 s. Re-tested the earlier Codex findings against `f001d56`. |
| C | Certificate profile, authority rules, HTTP claims, callers; plus an outside Codex critique | Ran `go test -race` and the two constructor fuzz targets (20 s each) on Go 1.27.0; wrote scratch tests for each variant it reports; checked every claim of the Codex critique against code or a probe. Codex ran nothing (its build cache was read-only), so its answer is from reading only. |

Common limits: all runs were offline; tests used loopback only; no reviewer ran
`scripts/gate.sh`, `make verify`, golangci-lint, mutation tests or the
repository's own rule check.

**The scratch tests are not in the repository.** Most "ran" evidence in this
document rests on test files that the reviewers wrote outside the repository,
for their own use, and that are not part of this commit or any other. They are
not published with this document and this document does not claim that another
person can repeat them. What it gives instead is, for each "ran" claim, one line
saying what the probe did (section 2a), enough to write it again. A claim marked
"not re-run" below is the reviewer's report and has been checked here only for
whether it is consistent with the code it cites. Reviewer C's scratch tests were
not retained where the author of this revision could find them, so all of C's
"ran" claims are "not re-run" and are described only as C reported them.

**What this revision re-ran itself.** Three of the most consequential probes
were re-run once each, against `129feae`, in a scratch clone outside the
repository, in the pinned toolchain image (Go 1.27.4), with the network
disabled and loopback only. The probes were A's and B's own scratch tests,
copied into the package directory of the scratch clone and not committed.
Results are in section 2a. One run each: this is not a repeat-run result and
says nothing about flakiness. No other probe was re-run. Nothing was re-run on
Go 1.27.0.

### 2a. What each "ran" claim did

"Re-run" means re-run by this revision on `129feae` as described above;
"not re-run" means only the reviewer's own report exists.

| Claim (finding or section) | Reviewer | What the probe did, in one line | Observed | Re-run? |
| --- | --- | --- | --- | --- |
| 300 idle sockets held, legitimate client still served (finding 1) | A | Start a HIGH `Server` on loopback with one pinned role; `net.Dial` 300 TCP connections that send nothing and stay open; make one real mutual-TLS GET with the pinned role certificate. | The GET succeeded with all 300 open. | Re-run: same result. |
| 30 s bound before the server closes an idle or half-sent connection (finding 1) | A | With the 300 open, read from the first idle socket until the server closes it; open one more and send 4 bytes of a TLS record header (`16 03 01 02`), then read until it closes. | Idle socket closed at 29.94 s; 4-byte socket at 30.00 s. | Re-run: idle closed at 29.92 s, 4-byte socket at 30.00 s. |
| Idle socket still open after 3 s (finding 1) | B | `net.Dial` one connection to a `Server`, set a 3 s read deadline, read. | Read timed out: still open. Nothing about 30 s. | Not re-run. |
| LOW gateway certificate not pinned at HIGH refused; one identity pinned at both HIGH and LOW accepted at both; same-subject certificate from another CA refused; reissue with the same key and serial but other bytes refused (finding 2) | B | Make one CA, HIGH and LOW server certificates and two client certificates; build `ServerFiles` and `ClientFiles` per case; connect a `Client` to a `Server` on loopback and record accept or refuse. | As stated in the finding. | Not re-run. |
| One issuing CA per route: LOW-issuer certificate pinned at HIGH, with `ClientCA` set to the HIGH issuer, refused (finding 2) | B | Root with two intermediates; server under the HIGH issuer; role certificates under each; same connection test. | Refused, "unknown certificate authority". The test prints the result and asserts nothing. | Not re-run. |
| RSA-1024 pinned leaf accepted at both ends (finding 3) | A, B, C | B: generate an RSA-1024 key, issue a server certificate and, separately, a client certificate under a test CA, pin each, and run a connection. | RSA-1024 server key and role key both ACCEPTED, as were Ed25519, RSA-2048 and P-384. | Re-run on B's test: RSA-1024 ACCEPTED as server key and as role key. A's and C's own probes not re-run. |
| 100-year validity accepted; zero serial and 21-octet serial accepted; negative serial refused at load; SHA-1 signed leaf refused; expired and not-yet-valid CA refused (findings 3, 4) | B (100 years also C) | Issue the certificate with the odd field under a test CA and run a connection; for the negative serial, patch the DER and call the loader. | As stated. | Re-run in the same test as the RSA-1024 probe: 100-year leaf and CA ACCEPTED, zero, 21-octet and 20-octet serials ACCEPTED, negative serial refused with "negative serial number" at load, SHA-1 leaf and expired and not-yet-valid CA refused. |
| Leaf profile: CA:TRUE leaf, `keyCertSign` leaf, CA used as its own role, dual EKU, Key Usage without `digitalSignature` accepted (finding 4) | A, B, C | Issue each shape under a test CA, pin it as role or server, connect on loopback. | Accepted, as stated. | Not re-run. |
| Intermediate with an explicit all-zero Key Usage and `serverAuth` accepted by a client; with `digitalSignature` only refused (finding 6) | C | Root issues an intermediate with an explicit all-zero Key Usage and `serverAuth`, and a pinned leaf; a `Client` connects (chain layout as C reported it). | Client handshake succeeded; with `digitalSignature` only it was refused. | Not re-run. |
| Newline and ESC from a server certificate's DNS name reach the client's `Error()` (finding 7) | B | A server certificate from an unconfigured CA with a DNS name containing a newline, a forged log line and ESC; connect with a `Client` to a host name; print `err.Error()` with `%q`. | The text was in the error; `errors.Is(err, ErrPeerUntrusted)` true. | Not re-run. |
| HTTP/1.0 request answered with HTTP/1.0 by a pinned server; no-ALPN client accepted; h2-only client refused (finding 8) | C (1.0); A (ALPN) | C: raw TLS client with the gateway certificate sends an HTTP/1.0 request line. A: `tls.Config` with `NextProtos` of `h2` only, and of none. | 1.0 answer returned; h2-only got a `no_application_protocol` alert; no ALPN accepted. | Not re-run. |
| Key reuse: leaf with the CA's key accepted; one key under HIGH and LOW `NewServer` accepted; role with the server's key and two roles with one key refused (finding 9) | B | Build each file set and call `NewServer` or run a connection. | As stated. | Not re-run. |
| Default group X25519MLKEM768, suite, ALPN, no ticket; `GODEBUG=tlsmlkem=0` gives X25519 (finding 14) | A (default group also B) | Connect a raw `tls.Client` with a session cache and read `ConnectionState` over 3 connections; A reports a second run with the environment variable set. | As stated. The first part is in A's retained scratch test; the second run is not recorded in the retained scratch files. | Not re-run. |
| 18 server refusal cases with the handler never called (section 5) | A | Table of 18 client configurations against a `Server` whose handler counts calls. | Handler count 0 for all refusals. | Not re-run. |
| 14 SAN variants, PEM strictness, cross-drop credentials, name constraints (section 5) | B | Table-driven tests over certificate and PEM shapes; each case run as a connection or as a load call. | As stated in section 5. | Not re-run. |
| Existing tests and fuzz (section 5) | A, B, C | `go test -race -count=1 ./internal/crypto/...`; `go test -run '^$' -fuzz FuzzNewServer -fuzztime 25s ./internal/crypto/mtls/` (C: both constructors, 20 s each). Command shape only; the reviewers' exact flags were not recorded. | No failures. Execution counts as C reported. | Not re-run. |
| Earlier Codex findings still fixed (section 5) | A, B | A: scratch tests for the drop-name binding, role on the server's key, empty-EKU and clientAuth-only authorities, request-form refusals, 101 and 302. B: the equivalent probes in its own tests. | As listed in section 5. | Not re-run. |
| Race detector with 32 goroutines by 10 requests (section 5) | A | Two clients to one `Server` on two listeners under `-race`. | Clean. | Not re-run. |
| IPv4-mapped IPv6 URL accepted against a certificate with only the IPv4 SAN (finding 17) | C | `NewClient` for the IPv4-mapped form of a loopback address, a server certificate with the IPv4 SAN only, then `Do`. | `NewClient` succeeded and `Do` returned no error. | Not re-run. |
| Different alerts for unknown CA and bad certificate (finding 19) | A | Connect with a certificate from another CA, and with an unpinned certificate from the right CA; read the alert the client sees. | "unknown certificate authority" versus "bad certificate". | Not re-run. |

The re-run output, in the parts that matter: the probe test printed
"legit client while 300 idle conns held: err=<nil> ok=true", "idle socket
closed by server after 29.919382173s", "partial-record socket closed by server
after 30.000736256s", and, for key kinds, "server key rsa1024 ACCEPTED" and
"role key rsa1024 ACCEPTED". The 300-socket probe dials 300 connections and
infers that the server holds them from the server closing the first at about
30 s; it does not count connections on the server side. The 30 s figure is the
`ReadHeaderTimeout` of `net/http`, as finding 1 says, not a value this package
sets.

Note on the input: the text of reviewer C's best-practice list was cut off in
the material handed to this document's author, after the start of its item 7
(about pinning the key exchange in code). Items 8 onward from C, if any, are not
represented here.

## 3. Findings, ranked

Ranking: findings are grouped by the highest severity any reviewer gave for
them: important (1 to 4), then minor (5 to 13), then note (14 to 19). Inside a
group the order is the author's judgement of how close the finding is to the
rule that a HIGH transfer is never sent by a LOW path, and then of how much
a person has to decide. It is not a count of reviewers: finding 2 was found by
one reviewer and sits above findings 3 and 4, which three reviewers found,
because it concerns route binding. The earlier version of this document said
"then by how many reviewers found it"; that was not what the order showed.
Severities are the reviewers' own, unchanged; where they differ, all are shown
and the difference is listed in section 7. "Found by" says which of
A, B, C reported it; "ran" means the reviewer produced the behaviour with a
test, "read" means from code reading only.

| # | Severity (per reviewer) | Area | File:line | Problem | Evidence | Recommendation | Found by | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | A: important. C: minor. | Pre-authentication resource use | `server.go:96-118,138-146` (A); `server.go:21,158-170` (C) | An unauthenticated connection is bounded only by the 30 s `ReadHeaderTimeout`, which `net/http` also uses as the TLS handshake bound. No cap on concurrent connections or per source. Each held connection costs a goroutine and a socket; a full handshake costs a hybrid key exchange and a signature before the client certificate is judged. The package comment and T-011 item 6 leave limits to callers; no caller adds one: at `129feae` the receiver passes a plain `net.ListenConfig` listener straight to `Server.Serve` (`cmd/receiver/main.go:63-64,224`), and a search of `cmd/` finds no semaphore, limit listener or connection cap (confirmed on merged code, by reading and `grep`). | A ran it (re-run at `129feae`, section 2a): 300 idle sockets held; a legitimate client still served meanwhile; idle socket closed at 29.94 s; a socket that sent 4 bytes of a record header closed at 30.00 s. The bound comes from `net/http` (go1.27.0 `server.go:969-981`), not from this package. C read the same code and the receiver's listener setup; not load-tested by C. B saw only 3 s of an idle socket. No existing test covers it (they use in-memory pipes). | Cap concurrent connections in `Serve` (semaphore or limit-listener wrapper); set an explicit handshake deadline in `recordConn`; shorten the 30 s window (C: to a few seconds); add a regression test (repo rule 6 allows the network only in `tests/acceptance/`). | A (ran), C (read), B (partial) | OPEN |
| 2 | B: important. | Role and route binding; issuing CA | `server.go:59-131`; contract `docs/ACCEPTANCE.md` 5.2 | A role certificate says nothing about route or drop; a role is only the file it was pinned from. One gateway identity configured as a role at both a HIGH and a LOW server is accepted at both. TM-30 says each gateway uses a route-specific identity, but no code or contract rule makes the HIGH and LOW identities differ. 5.2 lets one CA issue everything in tests. | B ran: a LOW gateway certificate not pinned at HIGH was refused (bad certificate); the same identity pinned at both servers was ACCEPTED at both; with one issuing CA per route and `ClientCA` set to it, a LOW-issuer certificate pinned at HIGH was refused (unknown certificate authority). So per-route CAs already work but are not required. | Decide (D-19, and a lead change to 5.1 to 5.3): one issuing CA per route and role; and/or a SAN naming role and route checked against the drop; and/or a provisioning check that no key or certificate is in both configuration sets. Code is small; contract and provisioning change is not. | B | OPEN |
| 3 | A: minor. B: important. C: minor. | Key strength and lifetime | `mtls.go:115-127,128-170,166-199`; `client.go:223-240` | No floor on key strength and no cap on validity. With no revocation (`mtls.go:29-31`; TM-37 names expiry as the bound on a stolen management key), expiry is the only automatic end to a stolen key, and none is enforced. | All ran and accepted: RSA-1024 pinned leaf at both ends (A, B, C); 100-year validity (B, C); Ed25519 leaves (A). Go itself refused SHA-1 signatures, negative serial, unknown critical or duplicate extensions, path length violations, expired or not-yet-valid CA (B). T-011 item 7 records "any key kind" as PROVISIONAL. | Decide a floor (A: ECDSA P-256/P-384, Ed25519, RSA at least 2048 if allowed; B: same; C: RSA at least 3072, or record that any key is accepted) and a maximum validity (A: e.g. 90 days; B: 90 to 398 days; C: e.g. one year), in a named constant, checked on every connection. Key floor is code only once decided; the lifetime cap needs a line in `ACCEPTANCE.md` 5.3 and a D-19 value. | A, B, C (all ran) | OPEN |
| 4 | A: minor. B: important (same finding as 3). C: minor. | Peer leaf certificate profile | `mtls.go:196-216`; `server.go:100-104`; `client.go:229-238` | Beyond chain, pin, EKU and drop name, nothing is required of the peer's own certificate. Accepted: a leaf with CA:TRUE; a leaf with `keyCertSign`; a CA certificate used as its own role (so the CA key is a client key); a leaf stating both serverAuth and clientAuth; Key Usage present without `digitalSignature` (Go does not check it); serial numbers of zero and of 21 octets. The CA:TRUE and dual-EKU cases are allowed on purpose (T-011 item 2 row 4, ACCEPTANCE 5.1). All need the pinned key's holder, so none is an impersonation path; they widen what a stolen role key is worth. | A ran: CA:TRUE leaf as role and as server, client+server EKU pinned. B ran: CA:TRUE server and role, `keyCertSign` role, CA used as role, zero and 21-byte serial. C ran: KU `keyEncipherment` only, KU `certSign` only, CA:TRUE, dual EKU. `client_test.go:73` currently expects a `certSign`-only certificate to be accepted as a server. | Refuse a peer leaf with CA:TRUE or `keyCertSign` (except the documented self-signed pin-as-own-authority case); if KU is present require `digitalSignature`; require a positive serial of at most 20 octets; optionally refuse the other side's EKU. The CA:TRUE, dual-EKU and KU rules change contract text or an existing positive test, so they need a lead task; B calls the serial rule code only. | A, B, C (all ran) | OPEN |
| 5 | A: minor. | Pin versus rotation and revocation | `client.go:166-179,210`; `server.go:62-90` | Each client pins exactly one server certificate; each server pins exactly one certificate per role, loaded once at start. A renewal, even with the same key, changes the bytes and needs a coordinated change on every peer. An expired certificate in a running server is refused by every client until restart. Removing a role needs reconfiguration and restart, with no stated time. "Pinning replaces revocation" holds only if reconfiguration is fast and certificates are short-lived. | A read the code and exercised every refusal case on loopback; rotation itself is not in the API so was not tested. B and C make the same point in their best-practice lists. | Allow a small set of pinned certificates per role or per server (or pin the SPKI hash, keeping the chain check); add reload (SIGHUP or file watch) and an expiry warning; state a target time to revoke in D-19. Contract change: ACCEPTANCE 5.1 and 5.3 say "byte for byte". | A (finding), B, C (best-practice) | OPEN |
| 6 | C: minor. | Presented authority with an empty Key Usage | `mtls.go:156` (configured authority), `mtls.go:242-254` (`allows`) | `loadAuthority` refuses a configured authority whose Key Usage is present without `keyCertSign` (empty included). An intermediate that a peer presents is judged by Go, which treats a zero KU mask as unrestricted. The two rules disagree. No program sends intermediates, so a path needs a non-package peer and a trusted CA that issued such an intermediate. This is the gap `T-011.md:262-264` lists as left open. | C ran: root issued an intermediate with an explicit all-zero KU and serverAuth EKU, and a pinned leaf; the client handshake succeeded. An intermediate with KU `digitalSignature` only was refused. | In `allows()` or a sibling check, refuse any authority after the first chain element whose KU extension is present without `keyCertSign`. | C | OPEN |
| 7 | B: minor. | Peer-controlled text in error strings | `client.go:275-281` | `handshakeError` wraps the library error with `%w`, so `Error()` includes DNS names from the server certificate with no quoting. A server that is not authenticated at all controls that text, newline and ESC included. Callers print it (gateway, control sync). | B ran: a certificate from an unconfigured CA with a SAN containing a newline, a forged log line and an ESC sequence produced a client error carrying all of it, and `errors.Is(err, ErrPeerUntrusted)` was true. Needs a DNS host in the URL; an IP host names no SANs. Key and certificate loading errors do not quote file content. B did not trace every printing path. | Do not put peer-supplied strings in `Error()`: return `ErrPeerUntrusted` with a fixed reason and keep the library error behind a method, or quote it; add a test that no control character reaches the error. No contract change. | B | OPEN |
| 8 | C: minor. | Claim "HTTP/1.1 only" | `mtls.go:9`; `server.go:202-213` | The package comment says TLS 1.3 only and HTTP/1.1 only. The server passes an HTTP/1.0 request to the handler and `Do` returns an HTTP/1.0 answer from a pinned server; nothing checks `r.Proto` or `response.Proto`. The server does not require ALPN, so a client offering none connects (A saw the same). T-011 already lists it as left open (`T-011.md:345`). | C ran: a raw TLS client with the gateway certificate sent a 1.0 request and got a 1.0 answer from the handler. A ran: an h2-only client gets a `no_application_protocol` alert; a client with no ALPN is accepted. | Either reject `r.ProtoAtLeast(1,1) == false` in `Server.authenticated` and check the answer's protocol in `Do` (optionally require ALPN), or reword the comment to say only `http/1.1` is offered in ALPN. | C (A, B observed ALPN behaviour) | OPEN |
| 9 | B: minor. | Key reuse checks are partial | `server.go:87-98` | Reuse is refused only inside one `NewServer` call (role against server key, role against role). Not refused: a leaf whose key is the CA's key; the same key behind both the HIGH and LOW server certificate (two calls); a client identity and a server identity across programs. The pin still holds, so the effect is that a host holding the CA key can mint certificates, not that it can impersonate a pinned role. | B ran: a server certificate and a role certificate whose key is the CA key were both ACCEPTED; `NewServer(HIGH)` and `NewServer(LOW)` with one key both returned nil; role with the server's key, and two roles with one key, were refused (`ErrConfig`). | In `NewServer` and `NewClient`, refuse a leaf whose key equals the CA's key; treat cross-process reuse as a provisioning check (see 2). | B | OPEN |
| 10 | B: minor. C: note. | Callers: key file loading (merged `cmd/` programs). **Confirmed in substance; one detail changed.** | `cmd/gateway/config.go:94-125`, `cmd/promotion/config.go:173-195`, `cmd/control/files.go:19-37`: regular-file check only; `cmd/receiver/main.go:509-523`: none | At `129feae`, no program checks the owner or mode of a key file, so a world-readable key is accepted (**confirmed**; the only mode test in `cmd/gateway`, `cmd/receiver`, `cmd/promotion` and `cmd/control` outside tests is `IsRegular`). The receiver's `readFile` still uses plain `os.Open` with no regular-file check, so a FIFO named as `--tls-key`, `--signing-key` or another file flag would block start-up (**confirmed** for the receiver). **Changed:** the gateway, promotion and control programs now open with `O_NONBLOCK` and refuse anything that is not a regular file, so the FIFO point holds for the receiver alone; they follow links on purpose (their comments say so) and none uses `O_NOFOLLOW` for these files. No program wipes key bytes after parsing (**confirmed**: no `clear(` or zeroing in the non-test code of the four). Outside T-011's paths. | Read and `grep` only, on `129feae`, by the author of this revision; not run. The original reports were by B and C (read) and A on a third branch (read). | One shared loader: `O_NOFOLLOW` for keys, regular file only, owner and mode no wider than 0600, size cap, best-effort wipe after parsing (Go gives no wipe guarantee), used by the receiver as well. To the owners of the cmd tasks. | A (read), B, C; re-read here | OPEN |
| 11 | B: minor. | Deterministic random source in a non-test file. **Confirmed, narrower than first written; not retired.** | `internal/authorization/internal/authztest/authztest.go:1-30` (now merged) | `authztest` is a fixed-seed ChaCha8 source (`rand.NewChaCha8` seeded from a hash of a label) in a normal `.go` file with no build tag, importing `testing`. "Imported by tests only" is a comment, not enforced by the gate: `tools/rulecheck` has no rule about importers of a test-support package that the author of this revision could find (a `grep` for `authztest` over `tools/` finds nothing; the rules found cover cryptography imports outside `internal/crypto`, skipped tests, retries, weakened assertions and judged tests). **Changed:** the package sits under `internal/authorization/internal/`, so Go's own `internal` rule already limits who can import it to packages under `internal/authorization/`; B did not say so. At `129feae`, every importer is a `_test.go` file (`grep` over the tree). Not a defect today. Two siblings now exist on main: `internal/receipts/receiptstest` (keys generated when a test runs; no `math/rand`) and `tests/acceptance/records` (non-test `.go` file using `math/rand/v2` ChaCha8 for synthetic content, imported by the acceptance fakes). | B's `grep` for importers was repeated here on `129feae` and agrees; the only production random source is still `crypto.Random()` returning `crypto/rand.Reader` (`random.go:14`, with a test). Not run. | Add a `tools/rulecheck` rule that fails the gate if a package outside `internal/authorization/` imports `authztest`, or if a non-test package outside the test trees imports anything that imports `testing`; or put `authztest` behind a test-only build tag. Optional; low value while the `internal` rule holds. | B; re-read here | OPEN |
| 12 | C: minor. | Contract text attributes a check to Go | `docs/ACCEPTANCE.md` 5.1, "An authority's usages" (about line 627) | The contract says the Go library refuses a chain whose authority EKU lists neither the usage nor any purpose. For an extension that lists nothing, Go restricts nothing; the refusal is this package's `allows()` (`mtls.go:242-254`). The outcome is met, the stated cause is wrong. `T-011.md:303-309,331-333` admit it. | C read. `ACCEPTANCE.md` is protected, so only a lead can change it. | Reword: Go applies a non-empty EKU list; the package refuses an empty one. | C | OPEN |
| 13 | A: minor. B: optional. | Time and randomness not injected | `client.go:166-179`; `server.go:98-108` | `AGENTS.md` says time and randomness are injected. The package sets neither `tls.Config.Time` nor `Rand`. ACCEPTANCE 5.1 deliberately says certificate validity is the system clock and `--now` has no effect on TLS. That does not rule out an unexported test clock. Expiry-boundary and skew cases cannot be tested except with certificates already expired or not yet valid; a wrong clock on an appliance with no trusted time source silently moves the window. | A grep: no `Time` or `Rand` field set. Expired and not-yet-valid certificates were refused at both ends against the real clock. Not tested: a machine with a wrong clock. B confirmed randomness: only `crypto.Random()`, no flag or variable reaches the callers' random field. | Optional: an unexported clock field for tests, without wiring `--now`; a deployment note to check time sync (D-19 or operations). | A, B | OPEN |
| 14 | A: note. | Key exchange depends on toolchain defaults and GODEBUG | `client.go:162-178`; `T-011.md` item 2 row 6 | Cipher suites and curves are left at toolchain defaults, so Go 1.27 negotiates hybrid X25519MLKEM768. The choice is sound, but `GODEBUG=tlsmlkem=0` silently removes the hybrid. Left open in T-011. | A ran: default curve X25519MLKEM768, suite `TLS_AES_128_GCM_SHA256`, ALPN `http/1.1`, no resumption; with `GODEBUG=tlsmlkem=0` curve X25519. `go.mod` has no `godebug` lines. B (Go 1.27.4) saw the same hybrid default. | Do not set `CurvePreferences` casually (per Go docs, setting it can drop the hybrid; see section 7 for C's differing item); add a program start-up check that refuses or logs a non-empty `GODEBUG`; add a test asserting the negotiated group on the pinned toolchain. Authentication stays classical (ECDSA), as expected today. | A, B | OPEN |
| 15 | A: note. | Real-socket behaviour untested in the repository | `internal/crypto/mtls/*_test.go` | Existing tests use in-memory pipes. Timeouts, negotiated version and curve, ALPN and ticket behaviour are not exercised on a real server and client. | A's own loopback tests cover them; all reviewers say the pipes-only suite passed. | Add a loopback test in `tests/acceptance/` (the only place repo rule 6 allows the network); this needs a lead or tests task. | A | OPEN |
| 16 | C: note (Codex claim, confirmed). | `ErrPeerUntrusted` cannot prove zero bytes were sent | `client.go:318-329`; `T-011.md:346` | When a caller's body error or a cancellation cause wraps `ErrPeerUntrusted`, the error alone does not prove that no application byte was sent. | C read only. | Document it, or return the sentinel only on paths that cannot have sent bytes. | C | OPEN |
| 17 | C: note. | IP SAN match looser than RFC 9525 for mapped addresses | `client.go`; `parseServerURL` | A client built for the IPv4-mapped IPv6 form of a loopback address accepts a certificate with only the IPv4 SAN, because `net.IP.Equal` treats them as equal. Harmless: pin and drop name still apply and the dial reaches the same host. | C ran: `NewClient` succeeded and `Do` returned no error. | Optional: reject IPv4-in-IPv6 addresses in `parseServerURL`. | C | OPEN |
| 18 | C: note (Codex claim, confirmed). | Client certificate sent even when the server's CertificateRequest names another CA | `client.go:179-183` | A departure from RFC 8446 section 4.4.2.3 (section from memory). Harmless here because the server was already verified before the client's certificate flight. | C read; from Go source, not a packet trace. | None required; note it. | C | OPEN |
| 19 | A: note. | Distinct alerts and CA names sent to an unauthenticated prober | `server.go` (Go defaults) | Go sends different alerts for unknown CA, bad certificate and expired certificate, and sends the CA subject names in CertificateRequest. This tells a prober which check failed. Small disclosure. | A observed: unknown certificate authority versus bad certificate. | Accept it, or collapse alerts if the threat model cares. | A | OPEN |

## 4. Recommendations against best practice

One merged, prioritised list. "Class" is the reviewers' own label
(hardening or optional); **no reviewer classed anything as a DEFECT**, and this
document does not upgrade any item. Items 8 and 18 below are the two mismatches between a
written claim and behaviour (the package comment's "HTTP/1.1 only", and the
sentence in `docs/ACCEPTANCE.md` 5.1 that credits Go with a check the package
makes); the reviewers classed item 8 as hardening and item 18 as optional.
Item 9, peer-supplied text in `Error()`, is not a claim-versus-behaviour item;
it is a hardening item about what an unauthenticated server can put in a log
line. "Decision
or contract?" says whether a decision record (D-19 or other) or a change to a
protected contract file is needed first.

| P | Class | Recommendation | Standard cited (as the reviewers gave it) | Effort | Decision or contract? | Finding |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | HARDENING | Cap concurrent connections and set an explicit handshake deadline in `Serve`; shorten the 30 s pre-authentication window. | RFC 9325 (BCP 195) on handshake DoS (section unsure); OWASP TLS Cheat Sheet; OWASP DoS guidance (general). | Small | No (A, C). Test location is constrained by repo rule 6. | 1 |
| 2 | HARDENING | Bind each role certificate to its route: one issuing CA per route and per role, with `ServerCA` and `ClientCA` set to it, and/or a SAN naming role and route that the server checks against its drop. | NIST SP 800-57 Part 1 Rev 5 key separation (section unsure); RFC 5280 4.2.1.6; private-PKI practice. Repo: TM-30, ARCHITECTURE point 3. | Medium (code small, provisioning large) | Yes: D-19 and a lead change to ACCEPTANCE 5.1 to 5.3 (B). | 2 |
| 3 | HARDENING | Enforce a key-strength floor and a maximum certificate validity, on every connection, in a named constant. Prefer short-lived certificates over revocation. | NIST SP 800-131A Rev 2 (RSA below 2048 not acceptable; exact wording unsure); NIST SP 800-57 Part 1 cryptoperiods (section unsure); RFC 9325 key sizes (section unsure); CA/B Forum lifetimes as a pattern only, not binding on a private PKI. | Small | A and C: yes (the "any key kind" choice is PROVISIONAL; lifetime needs ACCEPTANCE 5.3 and a D-19 value). B: floor and profile need no decision, lifetime does. See section 7. | 3 |
| 4 | HARDENING | Enforce a leaf profile: no CA:TRUE or `keyCertSign` on an end-entity certificate (except the documented self-signed pin case); if KU is present require `digitalSignature`; positive serial of at most 20 octets; optionally refuse the other side's EKU. | RFC 5280 4.2.1.3, 4.2.1.9, 4.1.2.2; RFC 8446 4.4.2.2 (from memory, C fairly sure); CA/B practice of one EKU per certificate (current program rules unsure). | Small | A and C: yes (changes ACCEPTANCE 5.1 or an existing positive test, `client_test.go:73`). B: serial, key floor and CA flag are code only. | 4 |
| 5 | HARDENING | Support more than one pinned certificate per role or per server (or an SPKI pin) so rotation can overlap; add reload and an expiry warning; state a measurable time-to-revoke in D-19. | NIST SP 800-57 Part 1 rotation and key-transition guidance (sections unsure); RFC 5280 3.3 (revocation) and short-lived certificate practice; RFC 9325 pinning discussion (B says it says nothing specific; A unsure of section). | Medium | Yes: contract change (ACCEPTANCE 5.1 and 5.3 "byte for byte") and D-19. Whole-certificate pinning was the owner's answer 1 (`T-011.md` item 0). | 5 |
| 6 | HARDENING | Production PKI (D-19): separate issuing CA per route and role, pathLen 0, name constraints (permitted DNS for the drop names and IP ranges, exclude URI, email and other DNS), root kept offline. A single CA for all certificates is acceptable in tests (5.2) and must not carry into production. | RFC 5280 4.2.1.9 and 4.2.1.10; private-PKI practice. A and B tested that Go enforces name constraints and pathLen. | Medium (provisioning) | Yes (D-19). The package does not require it today. | 2 |
| 7 | HARDENING | Make authority rules uniform: refuse a presented authority whose Key Usage is present without `keyCertSign`, as is done for the configured one. | RFC 5280 4.2.1.3 and 6.1.4 (C, from memory); 4.2.1.10 for name constraints. | Small | No (C). | 6 |
| 8 | HARDENING | State whether HTTP/1.0 and ALPN-less clients are accepted; enforce it or reword the package comment. | RFC 9325 on ALPN to prevent cross-protocol attacks (section unsure). | Small | No (C). | 8 |
| 9 | HARDENING | Keep peer-supplied strings out of `Error()` (fixed reason, library error behind a method, or quoted). | CWE-117, CWE-532, OWASP Logging Cheat Sheet. | Small | No. | 7 |
| 10 | HARDENING | Refuse a leaf whose key equals the CA's key; treat cross-process key reuse as a provisioning check. | NIST SP 800-57 key separation (section unsure). | Small | No (code); provisioning check ties to item 2. | 9 |
| 11 | HARDENING | One shared key loader: `O_NOFOLLOW`, regular file only (the receiver has no such check today), owner and mode 0600 or tighter, size cap, best-effort wipe; warn or refuse a group- or world-readable key at start-up. Go cannot zeroise memory, so file and host protection is the control. | OWASP Cryptographic Storage Cheat Sheet; NIST SP 800-57 Part 1 and Part 2 (sections unsure). | Small | No. Owners of the cmd tasks. | 10 |
| 12 | OPTIONAL | Keep `CurvePreferences` unset so toolchain defaults keep moving; refuse or log a non-empty `GODEBUG` at start-up; test that the negotiated group on the pinned toolchain is X25519MLKEM768. Authentication is not post-quantum. (C's item 7, on pinning the key exchange in code, is cut off; see section 7.) | Go `crypto/tls` docs for `CurvePreferences` (hybrid by default since about Go 1.24, A and B unsure of the exact release); RFC 8446 4.2.7 and 9.1; D-19's stated hybrid direction. | Small | No. | 14 |
| 13 | OPTIONAL | Add a loopback test of the real server and client (timeouts, version, curve, ALPN, no tickets). | Repository test rules; the reviewers' own results. | Medium | Yes: location rule (`tests/acceptance/` only). | 15 |
| 14 | OPTIONAL | Add a rule that no production package imports `authztest` or any `math/rand` source for key material. | `AGENTS.md` convention; NIST SP 800-90A/B (general). | Small | A lead task for `tools/rulecheck/`. Optional; see the re-check in finding 11. | 11 |
| 15 | OPTIONAL | Add an unexported test clock; require time sync on appliances; do not wire `--now` to TLS. B alternatively suggests passing an injected clock to `tls.Config.Time` where a caller has one. | `AGENTS.md`; RFC 5280 4.1.2.5; SP 800-57 key-state timing (unsure). | Small | The `--now` wiring would contradict ACCEPTANCE 5.1; the test clock would not. | 13 |
| 16 | OPTIONAL | Identity binding: the drop name is a DNS SAN that is not the connection's host. A URI SAN or a dedicated otherName would keep host name and role label apart (T-011 item 2a option D). DNS for synthetic certificates is reasonable until D-19. | RFC 9525; RFC 5280 4.2.1.6. | Medium | Yes (D-19). | 2 |
| 17 | OPTIONAL | Reject IPv4-in-IPv6 addresses in `parseServerURL`. | RFC 9525 (C). | Small | No. | 17 |
| 18 | OPTIONAL | Reword ACCEPTANCE 5.1 so the empty-EKU refusal is attributed to the package, not Go. | None. | Small | Yes: lead, protected file. | 12 |
| 19 | OPTIONAL | Alerts: accept the small disclosure, or collapse alerts. | RFC 8446 6.2; OWASP TLS Cheat Sheet. | Small | No. | 19 |

Deliberate deviations from best practice, and whether the stated justification
holds (reviewers' views):

| Deviation | Stated reason | Does it hold? |
| --- | --- | --- |
| No session resumption (tickets disabled at both ends; `DidResume` refused) | Every connection must pass every check; one request per connection. | Yes (A, B, C). A observed zero tickets over 3 connections. Cost is a full handshake per request, a performance matter only. If ever relaxed, re-check pin, drop name and time on resumption. RFC 9325 and RFC 8446 4.6.1 (sections unsure). |
| Pin the exact certificate bytes, not a key or a set | Owner's answer 1; a pin replaces revocation. | Partly (A, B, C). Holds only with fast reconfiguration and short lifetimes; neither exists yet (D-19). See finding 5. |
| Certificate time is the system clock, not injected | ACCEPTANCE 5.1: `--now` must not reach TLS. | Holds for the contract (A). It does not rule out an unexported test clock. See finding 13. |
| Any PKCS#8 key kind accepted (T-011 item 7, PROVISIONAL) | Defers key types to D-19. | A and C: it leaves RSA-1024 accepted, so it needs a recorded floor or an explicit statement. B: a floor does not need to wait. C also notes ML-DSA keys may load in Go 1.27 (unsure, not run). |
| A role certificate or server certificate may be CA:TRUE or state both EKUs | T-011 item 2 row 4; ACCEPTANCE 5.1; only exact pinned bytes are accepted. | Weak (A, C): low risk because of the pin, but it widens what a stolen role key is worth. See finding 4. |
| One CA may issue all certificates in tests (ACCEPTANCE 5.2) | Test convenience. | Holds for tests; must not carry into production (A, B). |
| No ECH, no 0-RTT, no tickets | Fixed, known, private endpoints; replay risk of 0-RTT. | Holds (B). RFC 8446 2.3 and 4.6.1 (sections from memory). A did not exercise 0-RTT with a client that sends it (Go has no server API for it). |
| Connection limits left to callers | T-011 item 6. | Not shown to hold: no caller adds one (A, C read the unmerged programs; re-read on the merged ones at `129feae`). See finding 1. |

## 5. Items verified OK

All of these were run unless marked "read". Same caveats as section 2: loopback,
Go 1.27.0 (A, C) or 1.27.4 in the pinned image (B), agent reviewers.

- **Existing tests.** `go test -race -count=1 ./internal/crypto/...` passed for A, B (including mtls with `-race`) and C; `go vet` was clean (A). FuzzNewClient and FuzzNewServer exist; C ran each 20 s (268,643 and 169,271 executions) and B ran FuzzNewServer 25 s, with no failures. FuzzClientDo, FuzzRole and FuzzRecordConnWrite exist and were not run.
- **TLS version.** TLS 1.3 only at both ends (`MinVersion` and `MaxVersion`); a client capped at 1.2 gets a protocol-version alert; a 1.2-only server is refused by the client with a plain error, not `ErrPeerUntrusted`, as documented (A, B, C). No `CipherSuites`, `VerifyPeerCertificate`, `GetConfigForClient`, `InsecureSkipVerify` or `Rand` set; system roots never used (A, C read).
- **Client authentication.** `RequireAndVerifyClientCert`. With no client certificate the server alerts "certificate required". For 18 server refusal cases the handler was never called and no HTTP byte was returned (A). Refused with the handler uncalled: certificate from another CA; unpinned certificate from the right CA; expired; not yet valid; no EKU; serverAuth-only; anyEKU-only; expired presented intermediate; presented intermediate without the CA bit; pathLen violation. Accepted as intended: valid pinned role certificate; clientAuth plus serverAuth; chain through a valid presented intermediate (A).
- **Client refusals.** All `ErrPeerUntrusted`, zero application bytes, and the client's own certificate not disclosed: unpinned certificate from the right CA; other CA; expired; not yet valid; no EKU; clientAuth-only or anyEKU-only; wrong IP SAN; no IP SAN; other drop name; both drop names; drop name only in CN; a CA with excluded DNS name constraints; a CA permitting only another name. A name-constrained CA permitting the names was accepted (A). A server that asks for no certificate is refused with zero application bytes (A).
- **Drop name.** One identity cannot serve both drops: both-names, other-drop, wildcard, upper-case, trailing-dot and no-DNS-SAN certificates are refused, and CN, URI and email SANs do not name a drop (B). Only the exact ASCII DNS SAN counts in 14 SAN variants (B). C read the matcher as a standard greedy glob and relays a 51,183-case cross-check from an earlier review. A did not re-run the wildcard variants.
- **Pin and chain.** The library verifies the chain, then the pinned DER bytes are compared (`bytes.Equal`; public data, so no constant-time concern). `VerifyConnection` is used, so it runs on every connection. A non-CA authority is `ErrConfig`; a self-signed CA:TRUE leaf as its own authority and pin is accepted. Same-key, same-serial reissue (not the pinned bytes) is refused (B). A one-element chain needs a verifying self-signature (`mtls.go:227-239`, C read).
- **Sessions.** No ticket stored over 3 connections, `DidResume` false (A); `DidResume` refused in `checked()` (C read). 0-RTT and ECH not exercised.
- **Earlier Codex findings** (reviews 1 to 3) re-tested on `f001d56` by A and B (A's tests are named in section 2; B's equivalent probes are among the tests behind section 2a): non-CA authority; `NewServer(LOW, HIGH certificate)` is `ErrConfig`; request-form refusals (other host, http scheme, Upgrade, Host, Content-Length, Transfer-Encoding, bad escape, space in target) opened no connection; a 101 answer is an error and a 302 is returned not followed; role certificate on the server's key is `ErrConfig`; clientAuth-only CA issuing a server certificate refused; a present-but-empty EKU authority refused. An intermediate with `anyExtendedKeyUsage` is accepted, as the contract says (B). Finding 11 of those reviews (loose PKCS#8 parsing) is deliberately left.
- **PEM and parsing.** Refused: two blocks, leading junk, BOM, headers, wrong type, trailing text, trailing DER in the certificate or key, key and certificate swapped, encrypted or EC keys. CRLF and a missing final newline accepted. Key and certificate loading errors do not quote file content (B).
- **Library-enforced.** Duplicate and unknown critical extensions, negative serial (at load), SHA-1 signatures, pathLen, expired or not-yet-valid CA, and CA name constraints are enforced by Go, not this package (B). Ed25519, P-256, P-384 and RSA end-entity keys all work (A, B).
- **Concurrency.** `-race` with 32 goroutines by 10 requests, two clients to one `Server` on two listeners, was clean; config is cloned per `Serve` and per connection (A).
- **Randomness and custom code.** `crypto.Random()` returns `crypto/rand.Reader`; no flag or variable reaches the callers' random field; no custom primitive (the custom code is name matching and request-form checks); `Server.Serve` discards `net/http` logs (A, B, C). No wording forbidden by repo rule 10 in the non-test mtls files (A grep). Neither client nor server lets a caller supply a TLS configuration or dial function (B).
- **Ordering in the handshake** (C, from Go source, not a packet trace): Go's own verification and `VerifyConnection` run before a TLS 1.3 client sends its certificate flight.
- **Callers** (read only; A, B and C read unmerged branches, and each statement was re-read on the merged `cmd/` programs at `129feae` by the author of this revision, with `grep`, not run): receiver takes the drop from the appliance role (`cmd/receiver/main.go:270-278`); gateway takes it from the route (`cmd/gateway/config.go:49-51`); promotion and control pass the HIGH drop name (`cmd/promotion/config.go:90`, `cmd/control/sync.go:157`); promotion sets a per-attempt timeout and a 4096-byte answer cap (`cmd/promotion/send.go:40-58`); control sets a 5-minute exchange timeout (`cmd/control/sync.go:29`); no `crypto/tls`, `tls.Config` or `InsecureSkipVerify` in non-test `cmd/` code. All confirmed on merged code.
- **Codex's own conclusion** (relayed by C, ran nothing): no path found for a correctly configured HIGH client to send HTTP bytes to a LOW-only certificate. C's reading and the suite agree; that is not proof.

## 6. What was not checked

- A person's cryptographic review of any of this. No reviewer approves the code.
- `scripts/gate.sh`, `make verify`, golangci-lint, the repository rule check, repeated runs, mutation tests, the package's coverage figures, the pinned container for A and C (B used it).
- Fuzz targets other than the two constructors (and B ran only `FuzzNewServer`).
- Behaviour on a machine with a wrong clock or a real NTP source; a real network path; load beyond 300 idle sockets on one loopback listener; slow-read and slow-body attacks.
- Rotation, reload, revocation and cryptoperiod procedures: none exist in the API; D-19 is open. A real PKI, HSM or on-disk key storage design does not exist yet.
- Whether HIGH and LOW private keys are kept apart in a deployment, and whether a LOW machine could be given HIGH's role and key. The package cannot tell.
- FIPS 140-3 mode (`GOFIPS140`), and whether X25519 or the ML-KEM hybrids meet NIST SP 800-52 Rev. 2 (A is unsure what that document lists). No statement of compliance with either is made.
- Wildcard variants of the drop-name "covers" rule (A); B's review of the key-usage fix of the third earlier review was not re-tested separately.
- ML-DSA certificate keys, which Go 1.27 may parse via `x509.ParsePKCS8PrivateKey` (C, unsure, not run). ECH and a client that sends early data.
- HTTP-layer residuals in T-011 "left open": hijack, body limits, the TLS 1.3 early-request window. Timing and side-channel behaviour of the Go library; the age and Ed25519 wrappers in `internal/crypto`; container image supply chain.
- Callers beyond how they call the package, and key-file handling as read (findings 10, 11); the `cmd` programs' own tests and behaviour under load; filesystem races (B read that gateway, promotion and control open once and fstat the same descriptor). Nothing in `cmd/` was run by anyone for this document. Nothing after `129feae` was looked at.
- No reviewer fetched an RFC or NIST text. Section numbers are from memory; those marked "unsure" must be checked before anyone relies on them. Patch-level Go behaviour may differ between 1.27.0 and 1.27.4.
- Codex could not compile; every Codex claim not listed as confirmed by C is unverified.

## 7. Disagreements between reviewers

1. **Pre-authentication exposure (finding 1).** A: important; C: minor. A measured it; C read the code and did not load-test. B observed only 3 s and does not rate it. This document shows both ratings and does not choose.
2. **Certificate profile and lifetime (findings 3 and 4).** B rates the combined finding important; A and C rate the parts minor. All three agree on what is accepted.
3. **Whether a key floor needs a decision.** A and C: yes, because "any key kind" is a PROVISIONAL owner choice (T-011 item 7). B: no, a floor does not need to be covered by that choice; only the lifetime figure needs a contract line and a D-19 value. The three also disagree on the numbers: RSA minimum 2048 (A, B) or 3072 (C); maximum validity 90 days (A), 90 to 398 days (B) or about one year (C). None of these figures is a decision.
4. **Time injection (finding 13).** A suggests an unexported test clock and says not to wire `--now`. B suggests passing an injected clock to `tls.Config.Time` where a caller has one, or recording that TLS uses the system clock. The B form could conflict with ACCEPTANCE 5.1 (as A reads it); neither tested this.
5. **Pinning the key exchange (finding 14).** A and B: leave `CurvePreferences` unset and test the negotiated group. C's item 7 begins "Pin the key exchange in code: set C..." and is cut off in the input; C also reports that an explicit `CurvePreferences` bypasses the `GODEBUG` `tlsmlkem` gate. These may be compatible (an explicit list that includes the hybrid keeps it whatever `GODEBUG` says, while a list without it removes it) but C's recommendation cannot be stated from what was provided. The person reviewing should read C's full item 7.
6. **Rotation severity.** A alone filed it as a finding (minor); B and C list the same direction only as best practice and did not rate it.
7. **Dual-EKU and CA:TRUE leaves.** Allowed by contract. A rates the CA:TRUE case minor and notes low risk because only pinned bytes are accepted; C recommends optionally refusing dual EKU; B groups them into its important finding. None disputes the facts.
8. **Revocation wording.** A says pinning is a valid alternative to CRL or OCSP, and a CA compromise alone does not admit a peer, but only with fast reconfiguration and short lifetimes. C cites TM-37 to say that expiry is the only bound on a stolen management key and that a 100-year certificate is accepted. These agree on facts and differ in emphasis.
9. **Toolchain.** A and C ran Go 1.27.0; B ran the pinned 1.27.4 image. Results agree where they overlap (default hybrid group, TLS 1.3 only, no resumption).

No reviewer contradicted another on a measured result.

## 8. What a person should look at first

1. **Findings 3 and 4 with D-19:** decide the key floor, maximum validity and leaf profile, because each says what a stolen or mis-issued role key is worth and there is no revocation.
2. **Finding 2:** whether one identity pinned at both a HIGH and a LOW server must be refused by the design (per-route CAs, a route SAN, or a provisioning check). This is the item closest to the "HIGH is never sent by a LOW path" rule.
3. **Finding 1:** whether the 30 s, uncapped pre-authentication window is acceptable for the receiver and gateway, and who owns the cap.
4. **Finding 5 and the revocation stance:** the target time to revoke and the rotation plan that "pinning replaces revocation" depends on.
5. **Finding 6 and 12:** the presented-authority Key Usage gap, and the contract sentence that blames Go for a package check; both are small but in a protected contract.
6. **The provisional choices of T-011 items 2 and 7** (any key kind, CA:TRUE and dual-EKU allowed, drop name as a DNS SAN), read against the reviewers' evidence above.
7. **Finding 7 and 8:** error text that an unauthenticated server controls, and the "HTTP/1.1 only" claim.
8. **Callers** (findings 10 and 11), now that the cmd programs are merged: the receiver's missing regular-file check and the key file checks (finding 10, confirmed on `129feae`), and the start-up `GODEBUG` check (finding 14). Finding 11 is confirmed but narrower than first written and low priority.
9. **The input gap:** read reviewer C's full item 7 on the key exchange before closing finding 14.

## 9. Changes from the first version

This version replaces the first draft (PR #80). It changes the document only;
no code and no contract file is touched, and no finding is closed.

1. Ranking rule restated in section 3 to say what the order is (severity group,
   then author's judgement); findings 12 to 14 were renumbered so that the two
   minor-rated items (old 13 and 14) are no longer below a note-rated one (old
   12, now 14). Cross-references were updated.
2. Section 4: the two claim-versus-behaviour items are 8 and 18, not 8 and 9.
3. Sections 1, 5, 6 and 8, findings 1, 10 and 11: re-checked against the merged
   `cmd/` programs on `129feae`. Finding 10 confirmed (one detail changed:
   only the receiver lacks a regular-file check). Finding 11 confirmed,
   narrower than first written (Go's `internal` rule limits importers). Neither
   is retired.
4. Section 2 and 2a: the scratch tests are not in the repository, stated
   plainly; each "ran" claim has a one-line description; three probes were
   re-run once each on `129feae` (the 300 idle sockets, the 30 s bound, an
   RSA-1024 pinned leaf) and all three gave the same result as reported.
5. Section 2 now lists reviewer A's re-test of the earlier Codex findings,
   which section 5 already credited to A and B.
