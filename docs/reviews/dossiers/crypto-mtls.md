# Review dossier: internal/crypto/mtls

**This is NOT a review.** It is a map of facts for a human cryptographic reviewer. It makes no claim that anything here is secure, correct or fit for use. Where it says what a test checks, that is what the test text says, not a finding that the check is sufficient.

Source: commit 9c57a4e (commit dated 2026-12-15). `internal/crypto`, `internal/api` and DECISIONS.md are identical at origin/main ea7ede5, so those line numbers hold there too; the importer list below is for 9c57a4e only (at ea7ede5 deploy/hosts/certs/bundle.go and make.go also import the package). Module go.mod: `go 1.27.0`. Paths are relative to `internal/crypto/mtls/` unless stated. Test certificates are generated at test time (helpers_test.go); this dossier did not read every test file for other data.

## 1. What the package does

Package doc: mtls.go:1-48.

- Client (type at client.go:133; `NewClient` at client.go:154-218): `NewClient(serverURL, drop, ClientFiles)` makes a client for one pinned server. `Do` sends one request per new connection (client.go:320). It is not an `http.RoundTripper` (client.go:124-132).
- Server (server.go:45-156): `NewServer(drop, ServerFiles)` and `Serve(ctx, listener, handler)` (server.go:182). Its doc comment says it answers only clients that show one of the configured role certificates (server.go:158-166); this dossier did not test that. `Role(r)` (server.go:255) gives the role name inside a handler.
- Gate (gate.go): a listener wrapper that runs TLS handshakes itself, with a concurrency limit and a deadline, and hands net/http only connections that finished the handshake (comment gate.go:11-22; `newGate` 48-60).
- Drops (drops.go): a process-wide record of which public keys were configured as server or role at the HIGH and LOW drop, to refuse some cross-drop key reuse (drops.go:72-99).
- GODEBUG check (godebug.go): `CheckGODEBUG` and `CheckProcess` refuse any `tls*` or `x509*` GODEBUG setting (godebug.go:22, 30, 48).
- Certificate handling (mtls.go:93-279): single-PEM-block parsing, authority checks, key/cert match, chain, usage and self-signature checks.

Configuration stated in code: TLS 1.3 only (client.go:175-176; server.go:135-136); `NextProtos` http/1.1 (client.go:185; server.go:142); `SessionTicketsDisabled` (client.go:186; server.go:143); HTTP/1.1 only (mtls.go:282); keep-alives off (client.go:212; server.go:199). Key exchange groups, cipher suites and signature algorithms are left to the toolchain defaults (mtls.go:28-30; godebug.go:10-15).

Non-test files outside the package that import it (repo-relative; imports only, this dossier did not trace which functions each calls): cmd/promotion/main.go, cmd/promotion/config.go, cmd/promotion/send.go, cmd/control/sync.go, cmd/receiver/main.go, cmd/gateway/main.go, cmd/gateway/config.go, internal/queue/upload.go, deploy/podman/demotool/main.go. (`internal/api/api.go` mentions `mtls.Role` in a comment only, line 101; it has no import.)

## 2. Where it handles keys, nonces, signatures or untrusted input

Nonces: none are created in the package. No `crypto/rand` import appears in the non-test files. Nonces, handshake randomness and key shares are not produced by this package; this dossier did not examine crypto/tls.

Keys

- Private key load: loadIdentity, mtls.go:173-204. One PEM block of type `PRIVATE KEY` (mtls.go:178), DER checked as one structure with `asn1.Unmarshal` and no trailing bytes (mtls.go:183-186), then `x509.ParsePKCS8PrivateKey` (mtls.go:188), must be a `crypto.Signer` (mtls.go:192), public half compared to the certificate's (mtls.go:196, helper mtls.go:208-211). Parser errors are deliberately not wrapped (mtls.go:187). The signer is placed in `tls.Certificate.PrivateKey` (mtls.go:199-203).
- Key held in server config: server.go:134-137 (`Certificates: identity`). Server keeps the config behind a func so `fmt` cannot print it (server.go:46-49).
- Client key: returned from `GetClientCertificate` as a copy of `identity` (client.go:181-184, 256-259).
- Key reuse records: drops.go `encodings` (55-61) stores public-key encodings (SubjectPublicKeyInfo as given, and as `MarshalPKIXPublicKey` writes it) in the global `configured` (drops.go:48). `claim` (drops.go:72-99) refuses a server key already used as server or role at the other drop (75-79) and a role key that is a server key at the other drop (80-86). Called at server.go:119.
- Key equality: `sameKey` (mtls.go:215-218) uses `Equal` or byte equality of SPKI. Used for role vs server key (server.go:106) and role vs role (server.go:110).

Signatures and certificate verification

- Chain verification is requested from crypto/tls by configuration (this dossier did not examine crypto/tls) (client: `RootCAs`, client.go:178; server: `ClientAuth: RequireAndVerifyClientCert`, `ClientCAs`, server.go:140-141). The package adds checks in `VerifyConnection`:
  - `checked` (mtls.go:232-239): TLS 1.3, not resumed, a peer certificate present, no verified chain that `unsigned` flags, and at least one chain whose authorities `allows` the usage.
  - `unsigned` (mtls.go:259-269): a one-certificate chain counts only if issuer equals subject byte for byte and `CheckSignatureFrom(self)` succeeds.
  - `allows` (mtls.go:247-252) and `states` (mtls.go:277-279): extended key usage handling for authorities and the peer's own certificate.
  - Client pin: `pinned` (client.go:223-240) compares `PeerCertificates[0].Raw` to the configured server certificate, requires the ServerAuth usage, and `namedBy(drop)`.
  - Server role: `role` closure (server.go:126-133) requires `checked` for ClientAuth, usage stated, and the raw certificate to be one of the configured role certificates; used in `VerifyConnection` (server.go:144-150) and again per request (server.go:244).
- Authority acceptance: `loadAuthority` (mtls.go:154-169) requires CA basic constraints valid and set, and, if a key usage extension exists, `KeyUsageCertSign`. Reason stated at mtls.go:148-153: the library does not ask this of certificates among its roots.
- Certificate validity time: system clock via crypto/tls. No `tls.Config.Time` is set in the non-test files (grep for `Time:` / `.Time =` finds none; the only `Time` token that is not part of a `Timeout` name is `time.Time{}` at gate.go:114, which clears a connection deadline).
- Signature algorithms, curves, minimum key sizes: not constrained here (no `CipherSuites`, `CurvePreferences`, key-size or validity-cap check in the package; T-011 item "Still open" lists key floor and validity cap as finding 3).

Untrusted input

- PEM/DER from files: `onlyBlock` (mtls.go:96-118): size cap `stpcrypto.ParserCeiling` = 64 MiB (internal/crypto/crypto.go:32), `pem.Decode`, exactly one `-----BEGIN ` and nothing after; `x509.ParseCertificate` at mtls.go:127.
- Server URL: `parseServerURL` (client.go:402-430), `dnsName` (client.go:434-450).
- DNS names in a peer certificate: `namedBy` / `covers` / `matchesLabel` (client.go:78-122). Wildcard matching here is wider than the standard library's (client.go:93-96).
- Requests built by callers: `accepts` (client.go:340-370), `originForm` (client.go:384-390), `isOneOf`, `asksUpgrade`.
- Network bytes at the server before authentication: gate.go `handshake` (94-126): `tls.Server(recordConn{conn}, config)` with a deadline (105-109), slot limit `maxHandshakes = 128` and `handshakeTimeout = 10s` (server.go:27-28). `recordConn.Write` (server.go:274-279) refuses to write bytes whose first byte is not a TLS record type 20-23.
- Network bytes after authentication: net/http server with `ReadHeaderTimeout` 30s, `MaxHeaderBytes` 64 KiB (server.go:189-198; mtls.go:91). No body or answer limit, no per-source limit (server.go:171-177).
- Server answers: client sets `MaxResponseHeaderBytes` (client.go:214); 101 is refused (client.go:333-336); body size is for the caller.
- GODEBUG strings: `CheckGODEBUG` (godebug.go:30-41) and `debug.ReadBuildInfo` (call at godebug.go:49; `checkProcess` 52-69).

## 3. Invariants the code relies on

Stated in comments, with where.

1. A caller never gets a `tls.Config`, so cannot loosen it (mtls.go:3-5).
2. The caller passes the correct `DropName` from its own established route, never from the URL, files or an answer (client.go:40-50; server.go:56-60). The package cannot check this.
3. The configured authority file is a real CA certificate; a leaf must not be trusted as its own authority except by the self-signed rule (mtls.go:148-153, 254-258).
4. The comments say crypto/tls verifies chain, host name (client) and time before `VerifyConnection` runs (client.go:187-188; server.go:138-139). This dossier did not check that against the toolchain.
5. `GetClientCertificate` is called only for a server that sent a CertificateRequest, within the handshake; the `asked` flag relies on that (client.go:253-269).
6. No session is resumed: tickets disabled, no `ClientSessionCache`, and `DidResume` rejected (client.go:186-188; mtls.go:233; server.go:143).
7. Each connection carries one request (keep-alives disabled both ends); the comments reason that every request therefore passed every check (client.go:129-132; server.go:174-175). Not verified by this dossier.
8. The key record is process-wide and in memory (drops.go:44-48); it does not cover other processes or hosts (server.go:68-75; drops.go). One key as a role at both drops is permitted (server.go:73-75; drops.go:70).
9. The toolchain's TLS defaults (groups, suites, signature algorithms) are acceptable; a program must call `CheckProcess` (mtls.go:28-30). **Fact: no non-test code under cmd/ or internal/ outside the package calls `CheckProcess` or `CheckGODEBUG`** (grep over the repo at 9c57a4e). Since T-279, gateway `run-once`, receiver `serve`, promotion `run-once`, control `sync` and `receipts` of deploy/podman/demotool call it before they read a file; deploy/hosts/certs, which connects to nothing, does not. It looks only at names that begin `tls` or `x509`: `fips140=on`, which narrows the TLS offer (no X25519 without ML-KEM, no ChaCha20-Poly1305 in Go 1.27.5), passes it.
10. A configured certificate's issuer, host and validity are judged per connection, not at load (mtls.go:37-40).
11. Revocation does not exist; a certificate stops being accepted when removed from configuration (mtls.go:34-36).
12. With TLS 1.3 a client may write its request before learning the server refused its certificate; those bytes may reach the server host (mtls.go:45-47).
13. Server certificates must name their drop by exact DNS SAN, with no SAN covering the other drop's name (client.go:73-91).
14. The comment says role identity comes from which configured raw certificate was shown, not from a name inside it (server.go:123-125; the `role` closure is at 126-133). Not tested by this dossier.
15. `Serve` does not log (server.go:179-181, 197).

## 4. What the tests and fuzz tests cover, and what they do not

Test files: client_test.go (1200 lines), server_test.go (685), load_test.go (502), helpers_test.go (581), godebug_test.go (174), limits_test.go (183), drops_test.go (161), fuzz_test.go (308). Certificates are generated at test time (helpers_test.go cited; other files not checked for fixed data). Connections in these tests are in-memory `net.Pipe` pairs (helpers_test.go:394, `memory` listener, `dial` replaced on the Client); helpers_test.go:4 and :36 say nothing listens or dials. This dossier found no `net.Listen` or `net.Dial` in the test files. Certificates use the system clock (`time.Now`, helpers_test.go:72-73, 147, 151).

Test names that touch each area, taken from the test files and not run (no claim that coverage is complete):

- Client: pinned server reachable; untrusted server refused (CA, pin, host, time, usage); authority self-signed rule; issued-authority rules; authority usage bounds; EKU of server cert; other handshake failures; no plaintext sent; context ending; no redirect following; single send; no resumption; refusing a server that asks for no certificate; drop-name matching and wildcard labels (`TestWildcardLabel`); request-form refusals (origin form, `%` escapes, reserved headers, upgrade/CONNECT, 101); transport settings (`TestClientTransport`).
- Server: other clients refused; self-signed rule; client usage; plaintext gets no answer; no resumption; one request per connection; `OPTIONS *`; no use of the default logger; `Role` only from a Server; own-drop requirement; request without role dropped; graceful stop; failed listener; refused arguments; `recordConn` writes only records; drop-name that is no drop.
- Limits (limits_test.go): stalled handshake closed at its deadline; only a few handshakes at once; authenticated connection keeps no place.
- Loading (load_test.go): file over parser ceiling; file forms; key must match certificate; authority must be a CA; key usage that signs nothing; roles and duplicate keys; URL forms; files not retained; nothing prints a key.
- Drops (drops_test.go): one key not serving both drops; server key not a role at the other drop; refused server claims nothing; concurrent claims.
- GODEBUG (godebug_test.go): name rules, `CheckProcess` with fake env/build info, the real build's record, hybrid group negotiated with defaults (`TestTheHybridGroupIsNegotiated`), client offers the hybrid group, group differs without the default.

Fuzz tests (fuzz_test.go, godebug_test.go): `FuzzNewClient` (inputs: URL, drop, four files), `FuzzNewServer`, `FuzzClientDo`, `FuzzRole`, `FuzzRecordConnWrite`, `FuzzCheckGODEBUG`. These exist for the exported parsers of untrusted input (AGENTS.md conventions).

Not covered, or covered only in a limited way, as far as this dossier could see (a reviewer should confirm):

- `onlyBlock`, `loadAuthority` and `loadIdentity` are not called directly by any test or fuzz case; they run through `NewClient` / `NewServer`. `loadCertificate` is called directly by tests, but to parse fixture certificates (client_test.go:587, 815; server_test.go:364, 448, 452, 678) and in a fuzz oracle (fuzz_test.go:180, 192-193), not as the subject of a test of its own.
- `FuzzRole` only asserts that a request not seen by a Server has no role (fuzz_test.go:257-272); it does not exercise the `role` closure with fuzzed connection states.
- `FuzzNewServer` and `FuzzNewClient` seed with well-formed and some malformed files; what the corpus does not reach is unknown here. This dossier did not run the fuzzers.
- Signature algorithms, key sizes, curves and cipher suites actually negotiated: only the key exchange group is asserted (godebug_test.go); T-011 says test certificates are ECDSA P-256. Other key types are not exercised as far as seen.
- Certificate validity: no cap on lifetime, no minimum key size (T-011 finding 3, open).
- Interop with any TLS stack other than crypto/tls: none.
- T-011's own "left open" lists (docs/requests/T-011.md:248-269, 335-357, 400-455) name known gaps, among them: handlers can hijack connections or reach `Request.TLS` objects; no body/answer/connection limits; PKCS#8 check bounds the outer structure only; HTTP/1.0 requests can reach a handler (server does not check protocol version); a cancellation cause can wrap `ErrPeerUntrusted`; a test oracle (`beyondRefusal`) infers alerts from record lengths.
- Time is not injected: the system clock is used (AGENTS.md conventions say time is injected). This is not in T-011's left-open lists; T-011 item 0 row 2 records the owner's answer that validity is judged by the system clock.
- Test files contain `InsecureSkipVerify: true` (client_test.go:253, 305), each marked as testing the server's check of the client.
- Whether the tests pass was not run for this dossier.

## 5. Provisional or open decisions it rests on

From docs/DECISIONS.md and the package comments:

- **D-19** (Provisional, DECISIONS.md:33): key provisioning and rotation. mtls.go:34-36 and client.go:48-50 say how certificates and keys are made, stored, rotated and revoked is D-19. D-19's text says hybrid post-quantum is a chosen direction for age recipients, and that nothing on main uses it yet; that is about age, not TLS. The package comment ties TLS key-exchange groups to toolchain defaults, which include a hybrid X25519/ML-KEM-768 group (godebug.go:10-15).
- Drop names `high-drop.synthetic.invalid` and `low-drop.synthetic.invalid` are PROVISIONAL (client.go:48-50; docs/requests/T-011.md). Their production form is D-19.
- docs/requests/T-011.md is a provisional task. Its header says all of the package's code is cryptographic and needs a person's review, and that approving a design is not approving code. It lists owner answers (item 0), open requests A (a peer leaf with CA:TRUE, not refused) and B (role certificate does not say which route it is for) at lines 400-455, and "One key under both drops" (item 10, line 456) with part blocked by a judged test (line 503).
- D-40 (Provisional, DECISIONS.md:49) and rule 8 of AGENTS.md concern HIGH data over LOW paths; the package's comments describe the drop-name and key-separation checks as support for that; the package cannot know the route (it is told by the caller).
- D-13 is Open (policy before any real data); not referenced by the package code. D-08 / ADR 0003 for the 64 MiB ceiling (internal/crypto/crypto.go:30-32), reused here as a file size cap.
- docs/ACCEPTANCE.md section 5: sections 5.1 and 5.2 are marked provisional as a whole (lines 612-615); the other subsections are not marked there.
- docs/requests/D-19.md exists; it also records the earlier X25519-first choice (its text predates the 2026-12-12 DECISIONS entry).

## 6. Questions the reviewer should ask

1. The GODEBUG check is documented as a start-up requirement, and the programs that use this package to connect or listen call `CheckProcess` (see 3.9). It passes settings with other names that change TLS, such as `fips140=on`. Is that intended, or should it refuse them too?
2. Which signature algorithms, key types and key sizes may a peer certificate use? Nothing here restricts them; T-011 finding 3 (key floor, validity cap) is open.
3. Is the byte-for-byte pin plus a single CA enough for the rotation plan under D-19, given there is no revocation and a rotation means reconfiguring every peer?
4. Request A (T-011.md:402; the section heading is at line 400): should a CA:TRUE or keyCertSign leaf be refused as a peer? Currently it is not, and a test expects that.
5. Request B (T-011 line 533): a role certificate does not bind to a route; the same identity can be a role at both drops. Is the planned fix (one authority per route, a name in the certificate, or provisioning checks) acceptable? The in-process key record (drops.go:48) does not cross processes.
6. `covers` / `matchesLabel` implement a wildcard rule wider than the standard library's (client.go:93-122). Is the rule correct for all label shapes, including internationalised and empty labels?
7. `unsigned` (mtls.go:259-269) accepts a one-certificate chain when issuer and subject bytes match and the self-signature verifies. Does that fully match the intent for a self-signed configured authority that is also the pin?
8. `allows` (mtls.go:247-252) treats an authority without an EKU extension as unrestricted, and one with an empty EKU extension as restricting. Does that match RFC 5280 usage and the library's behaviour at the pinned toolchain?
9. `VerifyConnection` runs after crypto/tls verification; is the `checked` function's reliance on `VerifiedChains` and `DidResume` right for TLS 1.3 on the server side with `RequireAndVerifyClientCert`?
10. The server answers each request through `s.role(*r.TLS)` again (server.go:244). Is the second check needed, and can `r.TLS` differ from the handshake state under this net/http version?
11. TLS 1.3 early client writes (mtls.go:45-47): is the residual exposure acceptable for HIGH data, given AGENTS.md rule 8?
12. The gate limits 128 concurrent handshakes with a 10 s deadline and has no per-source limit (server.go:171-172). Is that an acceptable availability posture?
13. `recordConn` only inspects the first byte of each Write (server.go:274-279). Is that enough to keep plain HTTP from being written beneath TLS, given how crypto/tls batches writes?
14. The package relies on a hybrid key exchange group being among the toolchain defaults (godebug_test.go). The test fails if a toolchain change or a GODEBUG setting removes the group (godebug_test.go:95-98); is that the right way to hold it, or should the groups be pinned?
15. Package code and tests use the system clock, while the AGENTS.md conventions ask for injected time (T-011 item 0 row 2 records the owner's answer). Is that intended for this package?
16. Handler-reachable state (hijack, `Request.TLS`, `ConnectionState.LocalCertificate`; T-011 lines 250-252, 347): should handlers be restricted?
17. Error messages can quote names from a peer's certificate (T-011 lines 256-257; e.g. mtls.go:111 quotes only the expected type, client.go:236 quotes the configured drop). Does any message path log peer-controlled text?

Not examined for this dossier: internal/crypto's other files, callers' use of the API, and the contents of docs/ACCEPTANCE.md section 5 beyond its headings.
