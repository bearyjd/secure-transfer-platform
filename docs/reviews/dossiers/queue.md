# Review dossier: internal/queue (and internal/queue/pkgrecord)

**THIS IS NOT A REVIEW.** It is a reading aid for a human cryptographic reviewer. It lists facts with file:line, makes no judgement that anything is secure, and decides nothing. Source: origin/main at 9c57a4e (worktree read only). Paths are relative to the repo root; `Q` = `internal/queue/`, `P` = `internal/queue/pkgrecord/`.

## 1. What it does

Package doc: `Q queue.go:1-27`. A gateway's persistent queue (docs/ACCEPTANCE.md section 6). One call to `Run` (`queue.go:224`) does, in order: check config and directories (`queue.go:205`, `store.go:98`), open and lock the state directory and bind it to a route (`store.go:164`), take entries out of the CDS egress spool through `cds.Receive` (`intake.go:43`, `durable.go:26`), verify and record each as queued or quarantined (`intake.go:372-531`), then give each queued package one upload attempt in ascending transfer id (`upload.go:34`). `Status` (`status.go:25`) reads the state directory without a lock.

What it does NOT do (relevant to the brief "encrypted package handling"): it never decrypts, never reads recipients' keys, and has no nonce, KDF, cipher or age code. `grep -i "nonce\|decrypt\|kdf"` over the non-test files of Q and P finds one line, a comment (`pkgrecord.go:98`, "not decrypted"); field and variable names with "ciphertext" exist. The ciphertext is treated as opaque bytes whose length and SHA-256 are compared with the signed manifest (`P pkgrecord.go:129-136`, doc `pkgrecord.go:97-98`: "The ciphertext is not decrypted and is not returned"). No primitive is implemented here (`pkgrecord.go:11-14`); signatures come from `internal/authorization/wire` and digests from `internal/crypto`.

`pkgrecord` (`P pkgrecord.go`): reads record 3 (signed source processing manifest) and record 4 (the whole `<transfer id>.pkg` file: manifest plus ciphertext) of docs/PROTOCOL.md. `Verify` (`pkgrecord.go:99`) and `VerifyManifest` (`pkgrecord.go:75`).

Upload: POST of the whole package file, content type `application/octet-stream`, to `/v1/ingest/direct` through a `Sender` (`upload.go:17,95-121`; `queue.go:95`), intended to be `*mtls.Client` (`queue.go:92-94`). Answers are parsed by `ParseAnswer` (`answer.go:41`).

Claims the code itself makes: an acknowledgement "is not a receipt and nothing here says that anything was delivered: a gateway cannot verify a receipt" (`queue.go:20-22`); `Acknowledged` "does not say that anything was delivered" (`queue.go:159-160`).

## 2. Where keys, nonces, signatures and untrusted input are handled

### Keys and signatures
- No private key, no nonce, no ciphertext key material in this package. The only key material is the trusted public key set: `Config.Signers wire.KeySet` "keys trusted for the purpose manifest-signing" (`queue.go:111`), supplied by the caller (cmd/gateway, not in scope here).
- Signature verification is delegated: `pkgrecord.Verify` -> `embeddedManifest` -> `VerifyManifest` -> `wire.OpenSigned(envelope, ManifestLimit, signers)` (`P pkgrecord.go:75-77,143-152`). The signature, key id lookup, protected header and signature length checks are in `internal/authorization/wire/signed.go:76-139` (outside this package; reviewer must read there). Key lookup by key id in `trusted.keys[kid]` at `wire/signed.go:85`; verify at `wire/signed.go:93`.
- Source binding: `m.Source != signed.Signer.ApplianceID` is refused as `IssuerMismatch` (`P pkgrecord.go:84-87`).
- Embedded manifest is re-encoded before verification: `wire.Encode(value)` at `P pkgrecord.go:147`. The comment at `pkgrecord.go:140-142` relies on the outer record having passed canonical-form steps 2-3 so the re-encoding equals the original bytes. The signature is therefore verified over bytes this code reconstructs, not over a slice of the input.
- Digest: `crypto.CheckDigest(ciphertext, manifest.CiphertextDigest[:])` at `P pkgrecord.go:133` (constant-time compare in `internal/crypto/digest.go:43`). Whole-file digest `crypto.Sum(data)` at `intake.go:435` and `intake.go:548`, hex-encoded with `fmt.Sprintf("%x")` and compared as strings (`intake.go:440,552`; `record.check` at `store.go:536` only checks length and hex characters); these are public values, not secrets, but the compare is not constant time.
- `AuthorizationDigest` (`P pkgrecord.go:61,186`) is parsed as 32 bytes and kept; nothing in this package compares it with an authorization record.
- Recipients are parsed to one of `[HIGH]`, `[LOW]`, `[HIGH,LOW]` (`P pkgrecord.go:214-227`); manifest must contain its own route (`:204`) and a HIGH route must not list LOW (`:207`). These are inconsistency checks on signed text; whether the ciphertext is actually encrypted to those recipients is not checkable here.
- Transfer id shape: 16 bytes, UUIDv7 version and variant bits only (`P pkgrecord.go:165-176`). Time/uniqueness not checked. `ProcessedAt` is parsed and never compared with a clock (`pkgrecord.go:62-63`).

### Nonces / freshness / replay
- None in this package. Duplicate handling is by transfer id and whole-file SHA-256: same id with another digest is `CONFLICT` (`intake.go:440-442`); same id and digest is dropped as a duplicate (`intake.go:492-506`). `ProcessedAt` is never checked for age.

### Untrusted input (file:line)
- Package bytes from the spool: size checks (`intake.go:414-423`), bounded read (`store.go:437-456`, `O_NOFOLLOW|O_NONBLOCK`, regular-file check, limit = min(limit, ParserCeiling)+1), re-check that read length equals stat size (`intake.go:428`).
- Item-count pre-check before decoding: `moreItemsThan(data, 1024)` (`P items.go:23`; `maxItems` `items.go:11`; call at `pkgrecord.go:100`). Then `wire.Decode(data, Limit)` (`pkgrecord.go:104`, `Limit = wire.ParserCeiling` = 67108864 at `wire/record.go:17`, 64 MiB, D-08), `wire.CheckRecord` field checks (`pkgrecord.go:112-125`, `manifestFrom` `:155-211`).
- Spool entry names: `cds.ParsePackageName` (`intake.go:103,318,406`), not-package names are quarantined by this package itself (`takeBadNames` `intake.go:88`); names starting with "." or ending ".tmp" are ignored (`intake.go:100`). Stored names are built only from a validated package name or the fixed word "entry" (`store.go:379-384`).
- Directory/link handling: `os.Root` confinement (`store.go:165`, `intake.go:89,339`), `Lstat` not following links (`store.go:315`), `O_NOFOLLOW` on reads (`store.go:439`). `takeIn` uses `os.Rename` on a full path outside the root (`durable.go:62-65`) and `syncSpool` uses `os.Open(path)` (`durable.go:97`), so those two are not root-confined.
- Receiver's answer: status, headers, body in `attempt` (`upload.go:114-120`, read capped at `maxAnswer+1` = 4097 bytes) then `ParseAnswer` (`answer.go:41-62`): Content-Type must equal exactly `["application/json"]`, no Content-Encoding, body <= 4096, `utf8.Valid`, `json.Valid`, a single object of string members with no duplicate keys (`stringObject` `answer.go:66-93`), `transfer_id` and `package_digest` equal to what was sent (`answer.go:47-50`), then exactly two accepted shapes (`answer.go:54-60`). Everything else is `NOT_ACKNOWLEDGED` and the package stays queued.
- TLS peer: errors matching `mtls.ErrPeerUntrusted` -> `SERVER_UNTRUSTED`, `mtls.ErrRequest` -> fault, any other error -> `SERVER_UNAVAILABLE` (`upload.go:105-112`). Pinning logic is in `internal/crypto/mtls/client.go:223-240,272-281` (outside this package). `Do` follows no redirect/retry is claimed in `queue.go:92-94`, as "what that type promises"; this package does not check it.
- State-directory files read back: `record`, `verdict`, `intent` via `decodeStrict` (unknown fields refused, trailing data refused) with a 4096-byte cap (`store.go:52,459-481`); `record.check` requires a valid transfer id, 64 lowercase hex digest, size 1..ParserCeiling and a state/code pair (`store.go:532-549`). The route file is compared as a string (`store.go:225`).
- The state directory is not treated as trusted by the code: the package doc says whoever can write in it can change what the gateway records, and the pre-send checks "limit what such a change can cause to be sent to a package that passes intake" (`queue.go:24-26`).

## 3. Invariants the code relies on

1. The `accept` path (`intake.go:491-531`) queues a package when: manifest verifies under a trusted manifest-signing key; transfer id in the manifest equals the id in the file name (`intake.go:458`); manifest route equals the gateway's `Config.Route` (`intake.go:460`); no different bytes are recorded under that id (`intake.go:440`); size within `MaxPackageSize` (`intake.go:421`). (`queue.go:8-12`)
2. Those checks are repeated on the stored bytes immediately before every send, including the size limit (`upload.go:47-66`, via `queued` `intake.go:536` and `verify` `intake.go:448`). Failure moves the file to quarantine, content kept (`unqueue` `intake.go:559`). Route: `verify` returns `WRONG_ROUTE` unless `manifest.Route == Config.Route`; that comparison is only in `verify` (`intake.go:460`), which `send` calls only if the record's size is within `MaxPackageSize` (`upload.go:58-63`; otherwise the file is unqueued as `PACKAGE_OVER_LIMIT`). Config route must be HIGH or LOW (`queue.go:207`).
3. A state directory is bound to one route at first use (`store.go:207-229`); one holding records or packages but no route file is refused (`store.go:213-221`). The appliance id is not bound (T-070 request, choice 4).
4. Spool and state directories must not contain each other (`store.go:96-120,138-159`).
5. One run at a time: exclusive non-blocking `flock` on the state directory (`store.go:180`). Second run is a fault.
6. Nothing is uploaded before it is durably recorded as queued: link, sync packages dir, then record write+sync (`intake.go:519-525`); `PointQueued` after (`:529`). Order: write temp, fsync file, rename (`writeFile`, `store.go:267-287`), then fsync of the directory (`writeJSON` calls `s.sync(dir)` at `store.go:293`; `sync` is `durable.go:82-92`).
7. A queued package leaves the queue only on an exact answer (acknowledged / held) or to quarantine. Held packages are never resent (`upload.go:37` only sends `stateQueued`). The package doc says nothing is deleted except second copies of bytes held already and adapter temp files (`queue.go:16-17`, `intake.go:286-289`; T-070 choice 9; D-26 open). The code also removes a file at the package path when no record exists (`intake.go:516`), a stale temp file (`store.go:269`), and drops entries in `removeEntry` (`intake.go:487`).
8. Intake after a kill is completed by the next run (`intake.go:23-39, 208-313`); nothing new is taken while the inbox holds something that cannot be completed (`intake.go:32-34`).
9. `wire.CodeOf(err)` distinguishes contract refusals from faults: a non-coded error from `pkgrecord.Verify` is a fault, not a quarantine (`intake.go:449-455`). The reviewer should confirm every refusal path in `pkgrecord`/`wire` carries a code, otherwise a bad package becomes a run fault rather than quarantine (`FuzzVerify` asserts this at `P pkgrecord_test.go:358-360`).
10. Item count bound: a record 4 that passes verification has 14 data items (`P items.go:5-10`); bound 1024 and code `TOO_LARGE` are PROVISIONAL. `moreItemsThan` "is not a decoder", stops at an unreadable head and reports no excess, relying on the decoder to refuse there (`items.go:13-22`).
11. Re-encoding the embedded manifest gives the original bytes (`P pkgrecord.go:140-142`).
12. `Reach` (`queue.go:117`, "Nil does nothing") and the unexported `before` (`queue.go:120-121`, "which only this package's tests set") are hooks that only observe, as their comments say; `durable.go:12-16` says "The program gives nothing to tell" and `TestOnlyDurableGoChangesTheDisk` is the test that holds the other files to `durable.go`. Not checked here: what cmd/gateway passes for `Reach`.
13. Time and randomness: no clock or randomness in this package other than the attempt timeout (`upload.go:96`, `attemptTimeout` `:28`). Provisional timeouts: 30 s + 1 s per 256 KiB (`upload.go:20-25`).
14. Transfer ids are used in file paths: the package path is `packagesDir/<id>.pkg` (`store.go:343`), the record path is `recordsDir/<id>.json` (`store.go:327,335`). The id comes from `cds.ParseTransferID` (`store.go:533`) or `cds.ParsePackageName` (`intake.go:406`), so the characters are restricted by those adapter parsers; no code in this package restricts them itself.

## 4. Tests and fuzz tests: what they cover, what they do not

Fuzz targets (all in-package):
- `FuzzVerify` (`P pkgrecord_test.go:347`): seeds from golden vectors; asserts coded refusals, no manifest with a refusal, accepted manifests are self-consistent. `FuzzVerifyManifest` (`:374`) same for record 3 (and length <= ManifestLimit).
- `FuzzMoreItemsThan` (`P count_test.go:29`): count agrees with the decoder, never panics.
- `FuzzParseAnswer` (`answer_test.go:85`): an acknowledged/held result only with status 200/409, exact `application/json`, body <= 4096, matching id and digest. Note it passes only a Content-Type header, so Content-Encoding handling is not fuzzed (a table test `TestParseAnswer` exists at `answer_test.go`, contents not itemised here).
- `FuzzStoredPackage` (`answer_test.go:116`), `FuzzPointKnown` (`quality_test.go`), `FuzzStatus` (`quality_test.go:62`, checks Status changes nothing and returns non-nil lists).
- `FuzzRunSpoolEntry` (`recovery_test.go:219`): arbitrary spool content under a valid package name; asserts it is quarantined, nothing sent, bytes kept. Its own comment says no package signed with a key made in the test can come from the fuzzer, so it only exercises refusal paths, never accept/upload with fuzzed bytes.

Example/vector tests: `TestPackageVectors`, `TestManifestVectors`, `TestNoKeyTrustsNothing`, `TestEveryFieldIsChecked`, `TestEveryPackageFieldIsChecked`, `TestNoChangedByteIsAccepted` (`P pkgrecord_test.go`); `TestAPackageOfVeryManyItemsIsRefusedBeforeItIsDecoded`, `TestTheBoundOnItemsIsExact` (`P items_test.go`).

Queue behaviour tests (`queue_test.go`): taken/sent once/kept; refused entries never sent; links not followed; exact limit; conflict vs duplicate; held never resent; damaged queued file not sent and replaced by a good copy; checks repeated before send; a planted record cannot send a package by the wrong route (`TestAPlantedRecordCannotSendAPackageByTheWrongRoute`); one route per state directory; one run at a time; attempt timeout; very-many-items package does not stop the queue.

Crash tests: `TestAKillAtEachCrashPointLosesNothing` (`recovery_test.go`), `TestAKillBeforeAnyOperationLosesNothing`, `TestAKillWhileAKillIsCompletedLosesNothing` (`kill_test.go`), `TestAFloodOfJunkEntriesCostsFewSyncsEach`.

Acceptance tests outside the package whose files match `grep -il "queue\|gateway\|internal/queue"` (not read for this dossier; a match says nothing about what they test): tests/acceptance/at05, at09, at10, at11, at12, at14, at15, at16, at17, at19, at25, at26, at27, at28, at29. docs/ACCEPTANCE.md line 24 lists AT-09, AT-11, AT-16, AT-17, AT-28 for the gateway.

Not covered, or not shown by what was read:
- No test or fuzz test exercises a real mTLS handshake in this package; the `Sender` is a fake in tests (`helpers_test.go`, not itemised). Pinning is T-011's tests.
- No test of decryption or of recipients actually matching the ciphertext; the package cannot do it.
- No fuzz of the accept path with a valid signature; no fuzz of `decodeStrict`/`record.check`/`readRecords` directly (FuzzStatus uses only "not a record" junk files, `quality_test.go:76`).
- Content-Encoding and multiple Content-Type header values are covered at most by the table test; verify in `answer_test.go`.
- No test that a constant-time compare is used for digests (it is not, for the string digests at `intake.go:440,552`).
- Resource cost of a legitimate or crafted package within the bound is measured but not bounded: T-070 request records, as peak resident memory on one machine, up to 134 MiB at 16 MiB and up to 565 MiB at 64 MiB (a valid package 105 and 360 MiB; "other shapes may cost more"), and says "the stall itself remains for a person" (docs/requests/T-070.md, section "A package that stopped the gateway").
- Memory/time: `readRegular` reads the whole package into memory (`store.go:455`); the whole package is also held for the request body (`upload.go:99`).
- Concurrency with `Status` is documented as best effort (`status.go:20-22`), tests not itemised.

## 5. Provisional or open decisions it rests on

From docs/DECISIONS.md:
- **D-08** Maximum transfer size, Provisional (64 MiB, equals wire parser ceiling): `Config.MaxPackageSize` upper bound is `wire.ParserCeiling` (`queue.go:209`); `P pkgrecord.go:7-8`.
- **D-06** CDS integration contract, Decided (file spool, clapet contract v1): intake uses the adapter `cds.Receive`.
- **D-11** Retry and redundancy, Provisional ("each transfer sent twice; no acknowledgement path"): the queue gives one attempt per run, and treats an authenticated reply as an acknowledgement. How this fits D-11's "no acknowledgement path" is a question, below.
- **D-26** Retention, deletion and backup, Open: queue keeps everything, so the state directory grows (T-070 choice 9).
- **D-12** Persistent storage, Provisional (SD card for development): durability code (`durable.go`) assumes fsync and directory sync are honoured.
- **D-19** Key provisioning and rotation, Provisional (hybrid post-quantum age recipients are the chosen direction; X25519 is what the code does; needs a person's cryptographic review). This package does not touch recipient keys, but the manifest's signing keys come from the same provisioning. Also `docs/requests/D-19.md` at 9c57a4e (added by 9c57a4e, section "Request of 2026-12-14: should the label name the recipient key?") is about naming the recipient key in the label; only its heading and a few lines were read.
- **D-16** LOW-to-HIGH encryption compatibility, Provisional ("SOURCE encrypts promotable LOW packages to both recipient sets"): the `[HIGH,LOW]` recipient list is accepted only for LOW routes (`P pkgrecord.go:207`).
- **D-40** whether a HIGH transfer may be sent through LOW infrastructure as ciphertext, Provisional (Design 1, separate paths, stays; rule 8 unchanged): the route-equality check (`intake.go:460`) is the mechanism here.
- **D-13** HIGH/LOW handling policies, Open (no real data until written).
- **D-14** Independent release authority, Provisional. (D-15, physical enforcement of cloud promotion, is Decided as "logical only" per docs/DECISIONS.md line 29; it is not a provisional or open decision.)
- Not DECISIONS ids but listed as PROVISIONAL in code and docs/requests/T-070.md: `QUEUE_CORRUPT` name (`queue.go:54-55`), attempt time limits (`upload.go:20-21`), item bound 1024 and `TOO_LARGE` code (`P items.go:5-11`), and T-070 choices 1-11 (all "built as recommended", none confirmed by the owner). The T-070 request header says the gateway status is PROVISIONAL.

## 6. Questions the reviewer might ask

1. `OpenSigned` is called with `ManifestLimit` 1024 and the embedded manifest is re-encoded (`P pkgrecord.go:147`). Is "encoding the item again gives the very bytes it had" (`pkgrecord.go:140-142`) guaranteed by `wire.Decode`'s canonical checks for every shape (indefinite lengths, tags, map ordering, integer widths)? What would happen if it were not: the signature would be checked over different bytes than the file holds.
2. Does the signature cover the route, transfer id, ciphertext digest and size, and recipients (the code says route is covered, `pkgrecord.go:59-60`)? Is anything in record 4 outside the signature other than the ciphertext bytes (which are bound by digest)? Is the ciphertext digest the SHA-256 of the age file as a whole, and is that the intended binding to what the receiver decrypts?
3. Key id selection: `trusted.keys[kid]` (`wire/signed.go:85`). How does the gateway load `Signers`, does it limit them to manifest-signing keys and to SOURCE appliances of the right route, and can one key be trusted for two purposes?
4. `Source` must equal the signer's appliance id (`pkgrecord.go:84`), but the queue never checks that this source is one the gateway should accept from beyond the key set. Is the key set the only allow list?
5. Nothing checks `ProcessedAt`, authorization digest, or recipients against any local policy. Is that intended for a gateway, and where are they checked?
6. Replay: a previously accepted package with the same id and bytes is dropped as a duplicate; after a state directory is replaced or recreated, the same package would, by the reading of `accept` (`intake.go:491-531`) and not by any test run for this dossier, be queued and uploaded again. Is replay protection expected at the receiver?
7. The check "a HIGH transfer is never sent by a LOW path" depends on `Config.Route` coming from the appliance record (`queue.go:107-109`) and on the pre-send re-verification. Is there any path that sends bytes that skipped `verify` (compare `send` `upload.go:47-66` with `accept` `intake.go:491`)? Note `send` verifies the bytes read in `queued`, then sends that same `content` slice (`upload.go:68`), not a second read.
8. What does a gateway acknowledgement prove? It is whatever an mTLS-authenticated receiver replied (`queue.go:20-22`). Does the receiver's answer carry any signature? (`ParseAnswer` has none.) Rule 9 of AGENTS.md says do not call anything delivered without a signed receipt; the package comments say nothing here says anything was delivered (`queue.go:20-22`) and report "acknowledged" with `result: COLLECTED`.
9. Digest strings are compared with `!=` and `==` (`intake.go:440,552`, `answer.go:49`). Is that acceptable for public values here?
10. `os.Rename(path, s.full(rel))` at `durable.go:64` and `os.Open(path+"/.")` at `durable.go:97` are not under `os.Root`. Is a hostile symlink in the spool a concern? (The spool entry itself is moved, not followed, per the comment at `durable.go:60-61`.)
11. Crafted-package cost: T-070 reports 565 MiB peak for a 64 MiB crafted file and that a run killed while judging an entry stalls the queue at every run. Is the 1024-item bound plus the decoder sufficient, and should the decoder (internal/authorization/wire) bound nesting?
12. D-11 says "each transfer sent twice; no acknowledgement path". How does the queue's acknowledgement and one-attempt-per-run model relate to it? Held packages (receiver answered 409 CONFLICT/INCONSISTENT) are never retried: is operator action defined?
13. The state directory is writable by anyone with file access (`queue.go:24-26`): which of the pre-send checks would still catch a planted record with a different digest or size, or a swapped package file? (`queued` compares size and SHA-256 with the record, then `verify` re-checks the signature; a planted package that is itself validly signed for the same route and id would still pass.)
14. `Config` has two hooks (`queue.go:117-121`): `before` is unexported and `Reach` is exported. Is there any way for a caller to alter behaviour with it beyond observing?
15. Fault vs quarantine boundary: any non-coded error out of `pkgrecord.Verify` aborts that entry as a fault and leaves it in the inbox (`intake.go:381-384`, `recoverInbox`), where it blocks further intake (`intake.go:32`). Which `wire` errors can be uncoded?
