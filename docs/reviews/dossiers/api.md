# Review dossier: internal/api

**THIS IS NOT A REVIEW.** It is a list of facts with file:line, to help a human
cryptographic reviewer. It makes no claim that anything here is secure, correct
or complete. Source: origin/main at 9c57a4e (detached worktree). Every line
cited below is for 9c57a4e; the files cited from internal/api, internal/receipts,
internal/crypto/mtls and internal/authorization/wire have no diff between 9c57a4e
and origin/main at ea7ede5. Files:
`internal/api/api.go` (467 lines), `api_test.go` (581), `quality_test.go` (49).
I did not run the tests: `go` is not installed in this environment, so no
coverage figure is given.

All paths are relative to the repo root; `api.go:N` means `internal/api/api.go`.

## 1. What it does

- The HTTP interface of a receiver, HIGH-DROP or LOW-DROP (api.go:1-14;
  docs/ACCEPTANCE.md section 7, 7.3 for who may ask what).
- The package does NOT do TLS itself. It is served behind `internal/crypto/mtls`,
  which authenticates the client and gives it a role (api.go:3-4). It gets the
  role through an injected `Config.Role func(*http.Request) (string, bool)`
  (api.go:100-102). `cmd/receiver/main.go:219` sets it to `mtls.Role`.
- Three roles (api.go:36-40): gateway, promotion, management. Routes
  (api.go:43-47):
  - gateway: `POST /v1/ingest/direct`, body `application/octet-stream`.
  - promotion (HIGH-DROP only): `POST /v1/ingest/promotion`, body
    `application/cbor`.
  - management: `GET /v1/receipts` and `GET /v1/receipts/<id>`.
  - anything else: 403 `FORBIDDEN` (api.go:171).
- Direct upload (api.go:343-410): open the package and check its signed manifest
  (`receipts.OpenPackage`, 344), route check (365), size check (367), then
  `commit` (392). Outcomes: collected, duplicate, quarantined on conflict.
  A package whose only fault is a ciphertext mismatch, with the right route and
  size, is held and answered 409 (352-363, 381-391).
- Promotion upload (api.go:415-448): `ParseBundle` (419), `CheckBundle` (422,
  steps P1 to P9 in internal/receipts/bundle.go:99-140), recipients must include
  HIGH (433), size (435), then `commit`. Every passing bundle is answered
  `RECEIVED` whatever the storage outcome (445-447, comment 412-414).
- A receipt is signed with the receiver's `SigningKey` for each upload that
  reaches `commit` or the hold path (api.go:310-313, `receipts.SignReceipt`);
  uploads refused earlier get no signed receipt. Receipt listing returns stored
  envelopes base64-encoded (api.go:260-272).
- Uploads refused inside `direct` or `promoted` write a local audit event via
  `rejected` (api.go:452-467). Refusals made earlier or elsewhere (403, 411,
  413, 415, 503, 400 `INCOMPLETE`, 500) call `refuse` and write none.
- The package says in its own doc that an answer is not a receipt and nothing
  there means delivery (api.go:12-13).

## 2. Where it handles keys, nonces, signatures or untrusted input

Keys
- `Config.SigningKey crypto.SigningKey` (api.go:91): the receipt key of this
  collection. Used only at api.go:312 (`receipts.SignReceipt(r, s.SigningKey)`).
  It is loaded in `cmd/receiver/main.go:408` from a seed file.
- `Config.Manifest wire.KeySet` (api.go:93): keys trusted for manifest signing.
  Passed to `receipts.OpenPackage` at api.go:344.
- `Config.Bundle *receipts.BundleTrust` (api.go:96): manifest, receipt and
  promotion trust sets plus `Destination`. Used at api.go:422.
- The package imports no `crypto/*`; it imports `internal/crypto` (api.go:30)
  and uses `crypto.Sum` (284) and the types `crypto.SigningKey` (91) and
  `crypto.Digest` (283). That is from its import list and the uses found by a
  read of the file.
- Client identity (certificate to role) is outside this package:
  `mtls.Role` at internal/crypto/mtls/server.go:255; it reads a context value
  set by the mtls middleware, which aborts if there is no completed TLS
  handshake (server.go:241-243) or if no role matches (server.go:245-247).

Nonces and randomness
- No nonce is created here. `Config.Random io.Reader` (api.go:108) is passed
  only to `receipts.EncodeLocalEvent` for audit event identifiers (api.go:461).
- Time: `Config.Now` (api.go:104) gives `ReceivedAt` (api.go:305) and the audit
  `OccurredAt` (api.go:459). `Config.Clock` (api.go:106) gives only connection
  deadlines (195, 208, 239).

Signatures
- Signing: api.go:310-313, called in the `Store.Commit` callback (319-330) and
  in the quarantine branch (383).
- Verification is not in this package. It happens inside
  `receipts.OpenPackage` (package.go:58, manifest open at 78),
  `receipts.CheckBundle` (bundle.go:99, `OpenReceipt` P2 and `OpenPromotion` P3).
- The receipt digest and promotion digest are computed with `crypto.Sum` over
  the raw bundle parts (bundle.go:113-120); the promotion digest is placed in
  the receipt (api.go:438, 305).

Untrusted input
- Request line: `r.Method`, `r.RequestURI` compared as sent, nothing cleaned or
  decoded (api.go:143-144, 154-164). The id after `/v1/receipts/` goes through
  `receipts.ParseID` (api.go:164-165).
- Role string from `Config.Role` is compared to constants (api.go:152-163).
- Headers: `Content-Length`, `Transfer-Encoding`, `Content-Type`,
  `Content-Encoding` (api.go:220-229).
- Body: allocated at `make([]byte, r.ContentLength)` (api.go:245) after the
  length is checked against a ceiling (227) and a slot is taken (231-237);
  read with `io.ReadFull` (246). Ceilings: `wire.ParserCeiling` for direct
  (155), `receipts.BundleLimit` for promotion (158).
- Body parsing: `OpenPackage` (344), `ParseBundle` (419), `CheckBundle` (422);
  `wire.CodeOf` (348, 425) maps errors to reason codes; an error with no code
  becomes a 500 (350, 427).
- Reason codes from refused uploads go into the response body and the audit
  event (api.go:360, 429, 466, 457-461).
- Stored data: `Store.Receipts(id)` result is base64-encoded and returned
  (api.go:261-271).

Other trust boundaries touched
- `Store.Commit`, `Store.Hold`, `Store.Audit`, `Outbox.Put` (api.go:319, 385,
  457, 335) write to disk; implemented in internal/storage (storage.go:240, 295,
  329; outbox.go:48). Not reviewed here.

## 3. Invariants the code relies on

Facts from the code or its comments; whether they hold is for the reviewer.
- `Config` is trusted and whole: `New` rejects a missing ApplianceID, a
  MaxPackageSize outside 1 to `wire.ParserCeiling`, or a nil Store, Role, Now,
  Clock, Random, Report (api.go:123-124, 126-127).
- Exactly two valid shapes: HIGH with Bundle and no Outbox and
  `Bundle.Destination == ApplianceID`; LOW with Outbox and no Bundle
  (api.go:128-133).
- `Config.Role` must report only roles from an authenticated certificate; the
  test uses a header instead and says so (api_test.go:27-28, 60-63).
- In `ServeHTTP`, `EnableFullDuplex` is called first (api.go:147-150), then the
  role and route are matched (api.go:151-171) before `upload` is called. The
  test `unread` (api_test.go:280-286) fails if a body is read, and is used in
  `TestChecksOfTheHead` (288-312).
- Transfer-Encoding must be empty and Content-Length present and non-negative
  (api.go:220). Content-Type must be exactly one value equal to the expected
  type (223); no Content-Encoding (224).
- The whole body is held in memory; at most `ingestSlots`=4 uploads (api.go:69),
  half each per role at HIGH-DROP (134-137), all to the gateway at LOW-DROP.
  The body buffers alone are at most slots x ceiling, with the ceilings at
  api.go:155, 158 (parser ceiling 67108864 at internal/authorization/wire/record.go:17; BundleLimit
  67110924 at receipts/bundle.go:21). Other allocations (parsing, `Store`) are
  not counted here.
- Body read deadline 5 minutes (api.go:71, 239); a failure to set it, other
  than "not supported", answers 500 (239-244).
- `OpenPackage` applies the parser ceiling, not the configured limit; the
  configured limit `MaxPackageSize` is this package's check (api.go:367, 435;
  package.go:55-57).
- A ciphertext mismatch is held only if route matches and size is within limit
  (api.go:355). The manifest used for those two facts is the one carried in the
  mismatch returned at package.go:97-100. Whether `OpenPackage` verified its
  signature before that point was not traced here.
- A direct upload is accepted only if `manifest.Route == Collection`
  (api.go:365). No recipient check on direct uploads in this package.
- A promotion requires HIGH among `m.Recipients` (api.go:433); the route of the
  bundled package must be LOW (bundle.go P4) and destination must equal this
  appliance (P6).
- A fault of the receiver's own answers 500 with the code `fault`
  (api.go:250-254) and is passed to `Config.Report`; the comment at api.go:109-111
  says these faults hold no package content and no key. The errors passed to it
  are wrapped from `OpenPackage`, `Store` and others, and were not traced. If the answer cannot be encoded
  the handler panics with `http.ErrAbortHandler` (api.go:189-193).
- Answer writing sets `Connection: close` and a short read deadline for what is
  left of the body (api.go:202, 207-211). Full duplex is enabled so an answer
  need not wait for the body (api.go:147-150).
- LOW-DROP: in code order the outbox write (api.go:334-338) comes before the
  answer is built (api.go:407-409 for direct, 445-447 for promotion); `Outbox.Put` itself was not read. The outbox write also runs for a
  Duplicate outcome (condition is only `outcome != Conflict`, 334); a test
  relies on this to repair a missing entry (api_test.go:456-473).
- `Store.Commit` calls the signing callback with the outcome and returns the
  receipt it stored (api.go:319); `collected` is the stored receipt passed to
  the outbox (api.go:335). Contract of Commit is in storage.go:240.
- Promotion answers do not distinguish collected, duplicate or conflict
  (api.go:442, 445; test api_test.go:515-519).
- The receipt `ReceivedAt` is the time of the check, not of arrival
  (api.go:281-282).

## 4. What tests and fuzz tests cover, and what they do not

Covered (api_test.go unless noted)
- Role x method x target matrix, both drops, 5 roles x 6 methods x 22 targets,
  including path-cleaning, percent-encoding, absolute URI, uppercase id,
  trailing slash, query (`TestWhoMayAskWhat`, 249-278).
- Head checks: no length, chunked, wrong or duplicate content type, content
  encoding, length over the ceiling, short body (`TestChecksOfTheHead`,
  288-312); `unread` (280-286) fails if a refused head's body is read.
- Busy: per-role slot behaviour, 503 `BUSY`, both roles (`TestBusy`,
  `TestBusyIsOfOneRole`, 365-414).
- Direct uploads: malformed, wrong route, over limit, over limit with inconsistent
  ciphertext, held mismatch, collected, duplicate, conflict, audit records, one
  outbox entry (`TestDirectUploads`, 416-452).
- Outbox fault and repair (`TestOutboxFault`, 456-473).
- Bundles: bad bundle, not eligible, over limit, tampered package, collected,
  duplicate, conflict answered alike (`TestBundles`, 475-524).
- `New` refuses mixed configurations (`TestNewRefusesAMixedConfiguration`,
  526-549).
- Failing clock and gone store give 500 and are reported
  (`quality_test.go:14-49`).
- Fuzz: `FuzzServeHTTP` (api_test.go:551-581) fuzzes role, method, target and
  body against a HIGH-DROP handler with four seeds; fails on a status of 500 or
  above or a status outside {200, 403, 409, 413, 422}.
- Acceptance tests (not read in depth): a grep for `/v1/ingest` finds
  tests/acceptance/receiver_test.go, gateway_test.go, at16_test.go and
  at29_test.go, the fake programs tests/acceptance/fake/{gateway,promotion,
  receiver}/main.go, and tests/soak/faults_test.go. What they assert was not checked.

Not covered, or not shown by these files
- `mtls.Role` is not used in any internal/api test; a request header stands for
  the certificate (api_test.go:27-28). The link between a real client
  certificate and a role is tested, if at all, in internal/crypto/mtls and the
  acceptance tests, not here.
- The fuzzer sets `Content-Length: "set"` and reads from `bytes.NewReader`
  (api_test.go:567-571); `r.ContentLength` there is the length of the reader, not
  a fuzzed value. The fuzzer is HIGH-DROP only, with fixed Content-Type per
  target, and does not vary headers.
- The fuzz oracle fails on any status outside the five listed (api_test.go:
  577), so a 400, 411, 415 or 503 would fail it; the fuzzer's fixed headers
  and reader length are what keep those from arising (not analysed further).
- No test for body timeout (`bodyTimeout`), `drainTimeout`, `answerTimeout`, the
  full duplex setup, or the `http.ErrAbortHandler` panic at api.go:192: a grep of the two test files
  for those names finds nothing. The clock in tests is fixed (api_test.go:
  64-70), so deadlines are not exercised against time.
- No test of `ingestSlots` memory behaviour under real large bodies; tests use
  `limit = 4096` (api_test.go:30), while production ceiling is 64 MiB.
- No unit test of base64 output of `list` beyond count (`b.receipts`,
  api_test.go:145).
- No test that a role other than the three can be returned and refused except
  "other" in the matrix (api_test.go:265).
- No timing or side-channel test. I did not analyse the comparisons in this
  package for timing.
- Coverage, mutation score: not measured by me (no `go`). D-28 gives a threshold on
  changed lines; D-29 is a mutation ratio over changed functions.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- D-08 Provisional: maximum transfer size 64 MiB; ParserCeiling equals it
  (api.go:89, 123; internal/authorization/wire/record.go:17).
- D-19 Provisional: key provisioning and rotation; X25519 age recipients stay
  what code does, hybrid post-quantum is the direction. This package signs
  receipts and verifies manifest keys but does not do the encryption; the key
  loading (`cmd/receiver/main.go:408`) depends on whatever D-19 settles.
- D-09, D-10 Provisional: volume and throughput; the slot count and timeouts
  (api.go:69-76) are not tied to either in the code (no decision is cited
  there).
- D-14 Provisional: independent release authority (SOURCE's local policy file).
  I could not tie it to anything in this package; no link is claimed.
- D-13 Open: handling policies HIGH and LOW; routes `High` and `Low` and
  eligibility (api.go:433) rest on the contract, not on a written policy.
- D-15 Decided: cloud promotion is logical only; the promotion route
  (api.go:157) is an application path.
- D-18 Provisional: CONTROL may not see HIGH content, receipts only; the
  management role reads receipts only (api.go:160-170).
- D-26 Open: retention, deletion, backup; stored packages and audit events
  have no stated retention.
- D-39 Provisional: not yet judged on `main`; relates to what appears in output
  (api.go:109-111 says `Report` holds no content or key).
- D-40 Provisional: today's separate HIGH and LOW paths stay in force;
  docs/ACCEPTANCE.md 7.3 itself is marked provisional (requests/T-005.md item 8,
  requests/T-150.md).
- The package was merged as "(provisional)" in commit 6b8a91e (T-080).

## 6. Questions the reviewer might ask

1. `Config.Role` is the only identity input. What stops a caller of `New` from
   passing a function that reads a request field? (`cmd/receiver/main.go:219`
   passes `mtls.Role`; `api.New` cannot check this.)
2. Does `mtls` guarantee one role per client certificate, and what happens
   when a certificate chains to two role roots? (server.go:240-255.)
3. `make([]byte, r.ContentLength)` (api.go:245) allocates the declared length
   before any byte arrives. With 4 slots and 64 MiB that is up to 256 MiB; is
   that acceptable on the target hardware, and is a slow-loris held for the 5
   minute deadline acceptable (api.go:71)?
4. The body deadline is set by `ResponseController.SetReadDeadline`, and
   `ErrNotSupported` is ignored (api.go:239-241). Can the server in use ever
   return ErrNotSupported, which would leave a body read with no deadline?
5. The hold path (api.go:352-363, 381-391) stores a package whose ciphertext
   does not match its signed manifest. Is it right that this path only checks
   route and size and not recipients or expiry? What is the rationale for
   `Store.Hold` and its limits on count or size?
6. Direct uploads do not check recipients; promotion does (api.go:433). Is that
   asymmetry intended?
7. Is it correct that `prepare` takes `Now()` after `OpenPackage` and the
   authorization-expiry check is not in this package (api.go:288)? Where are
   authorization validity and expiry checked for direct uploads?
8. Duplicate detection and conflict are by `Store.Commit` (storage.go:240).
   What is the key (transfer id, digest)? Can an attacker with a gateway
   certificate cause a Conflict that blocks a legitimate transfer id
   (api.go:325-326, 403)?
9. At LOW-DROP the outbox is written for Duplicate too (api.go:334). Is the
   outbox receipt argument `collected` the receipt of the first collection in
   that case?
10. The answer to a promotion is `RECEIVED` for conflict, and the conflict
    receipt is `Quarantined` (api.go:326, 442-447). Does this leak or hide
    anything for the promoter role?
11. `string(code)` from `wire.CodeOf` and `mismatch.Manifest.TransferID` flow
    into the response and the audit record (api.go:360, 466). Is the code set
    closed in `wire`?
12. Receipts are signed with the same key for all outcomes and ingest kinds
    (api.go:310-313). Is domain separation of the signed bytes done inside
    `receipts.SignReceipt` (receipts/receipt.go:136)?
13. `panic(http.ErrAbortHandler)` on a marshal failure (api.go:192): is the
    connection closed with nothing written, and is that the intended signal to
    the client?
14. The fuzz test accepts only a narrow status set and does not vary lengths or
    headers. Is that enough for a function that parses untrusted input
    (AGENTS.md conventions require a fuzz test per exported parser; `New` and
    `ServeHTTP` are the exported functions here)?
15. Provisional status of ACCEPTANCE 7.3 and D-19: what must change in this
    package if the key scheme or the role table changes?
