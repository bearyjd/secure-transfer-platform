# Review dossier: internal/crypto

**This is NOT a review.** It is a map of facts, with file:line, prepared to help a human cryptographic reviewer. It makes no claim that the code is correct or secure. No person has reviewed this code (docs/requests/D-19.md, "What this does not change"). Nothing was executed for this dossier: the `go` toolchain was not installed in the preparing environment, so no test, fuzz or coverage figure here was measured.

Source: origin/main at 9c57a4e. All paths are under `internal/crypto/` unless stated. `go.mod:6` pins `filippo.io/age v1.4.0`; `go.mod:3` is `go 1.27.0`. Synthetic data only.

Scope: the package files `crypto.go`, `digest.go`, `random.go`, `sign.go`, `encrypt.go` (about 650 lines). The sub-packages `mtls/` (TLS pinning, T-011) and `samples/` (T-252, provisional sample modules, not used by production code: `tasks/tasks.toml:543` says nothing imports it outside its tests) are listed but not covered.

## 1. What it does

The package doc (`crypto.go:1-26`) says it is the only place services reach cryptography (AGENTS.md rule 7) and that no primitive is implemented here. It wraps:

- SHA-256: `Sum`, `CheckDigest`, `KeyIDOf` (`digest.go:26`, `:35`, `:50`). Uses `crypto/sha256`, `crypto/subtle`.
- Ed25519: `SigningKey`, `VerifyKey` and their constructors, `Sign`, `Verify` (`sign.go:23-175`). Uses `crypto/ed25519`.
- age with X25519 recipients only: `Recipient`, `Identity`, `Encrypt`, `Decrypt` (`encrypt.go`). Uses `filippo.io/age`, `filippo.io/age/plugin`, `crypto/ecdh`, `encoding/base32` (used to read the public key out of age's text form).
- `Random()` returns `crypto/rand.Reader` (`random.go:14`).

Common limits: `ParserCeiling = 64 << 20` (`crypto.go:32`), `MaxRecipients = 64` (`encrypt.go:25`), `KeyIDSize = 16` (`digest.go:13`; kid is the first 16 bytes of SHA-256 of the raw public key, `digest.go:54-55`). Sentinel errors at `crypto.go:35-56`.

Explicitly not decided here (`crypto.go:10-22`): the transfer limit (D-08), which key may sign which record, HIGH/LOW classification, whether LOW is also encrypted to HIGH (D-16), how keys are made, stored, rotated (D-19).

Production callers outside the package (non-test, from grep of `crypto.` calls; packages imported under the name `stpcrypto`, deploy/hosts/certs/bundle.go and internal/crypto/mtls/mtls.go, were not in the grep and use only `ParserCeiling` and `ErrTooLarge`): `NewVerifyKey` in internal/authorization/verify.go:120, internal/retrieval/trust.go:87,136, cmd/source/checks.go:152, cmd/receiver/main.go:342,356, cmd/gateway/config.go:60, cmd/control/config.go:53,74, cmd/promotion/config.go:107, cmd/transferctl/config.go:61,170, deploy/podman/demotool/main.go:154. `Encrypt` in cmd/source/send.go:175 and as a probe in internal/routing/recipients.go:60, cmd/transferctl/config.go:166. `Decrypt` in internal/retrieval/open.go:61. `ParseIdentity` in internal/retrieval/trust.go:41, cmd/transferctl/devinit.go:152. `GenerateIdentity` in cmd/transferctl/devinit.go:146. `Random()` in cmd/receiver/main.go:67, cmd/control/main.go:126, cmd/transferctl/main.go:84. Sites that make private signing keys or recipients, non-test and outside this package: `NewSigningKey` (a seed enters the process) in cmd/control/config.go:98, cmd/promotion/config.go:152, cmd/receiver/main.go:408, cmd/source/checks.go:168, cmd/transferctl/config.go:80. `GenerateSigningKey` in cmd/transferctl/devinit.go:138, with `Seed()` called on the result at cmd/transferctl/devinit.go:142 to write the seed to a file. `NewRecipient` in internal/routing/recipients.go:53 and cmd/transferctl/config.go:161. Under tests/acceptance, a `Seed()` method of the suite's own `SigningKey` (stdlib `crypto/ed25519`, not `crypto.SigningKey`) is defined at tests/acceptance/records/transfer.go:29 and called at tests/acceptance/fake/source/main.go:813; it is not a call into this package. Test helpers (internal/receipts/receiptstest, internal/retrieval/retrievaltest), the non-_test helper internal/authorization/internal/authztest/authztest.go:32 (`GenerateSigningKey`), and internal/crypto/samples also call these functions and are not listed.

## 2. Where it handles keys, nonces, signatures, untrusted input

### Keys and secrets
- Ed25519 private key held as a closure returning `ed25519.PrivateKey` with the stated aim that `fmt` does not print it (not verified here): `sign.go:23`, `Format` at `sign.go:99`. Same design for age identity: `encrypt.go:134`, `Format` `encrypt.go:212`.
- `NewSigningKey(seed)`: exactly 32 bytes, 64-byte expanded key refused, `ed25519.NewKeyFromSeed` (`sign.go:42-48`). Seed is copied.
- `GenerateSigningKey(random io.Reader)`: reads 32 bytes with `io.ReadFull` from the caller's reader, nil reader refused (`sign.go:53-62`). Randomness is injected.
- `SigningKey.Seed()` returns a copy of the secret (`sign.go:79`); `Identity.SecretText()` returns the secret in age text form (`encrypt.go:203`). Both are for "the code that stores keys".
- `GenerateIdentity` calls `age.GenerateX25519Identity` (`encrypt.go:143-148`). Randomness cannot be injected (doc comments `encrypt.go:140-142`, `:228-229`).
- `ParseIdentity`: exact length 74 and prefix `AGE-SECRET-KEY-1` required, then `age.ParseX25519Identity`; age's error is dropped, the code comment says so it cannot quote key characters (`encrypt.go:155-165`).
- `newIdentity` derives the raw public key by decoding age's bech32-style text with a local `base32` alphabet, then requires `NewRecipient` to accept it and age to encode it back to identical text (`encrypt.go:171-190`). The 52-character group is decoded with Go's `base32` and no check is made here that the unused trailing bits are zero; only the round trip catches a difference. This is hand-written parsing of key material around age's text form; a reviewer may want to read it.
- `VerifyKey`: `NewVerifyKey(alg, key)` requires alg `ed25519`, 32 bytes, and not one of seven byte patterns with the top bit masked (14 encodings) known as small-order (`sign.go:117-148`). The byte list is hand-written (`sign.go:138-144`); `smallOrder` compares hex strings, not points.
- `NewRecipient(purpose, alg, key)`: purpose maps to HIGH/LOW (`encrypt.go:68-75`), alg `x25519` (`:76`), 32 bytes (`:79`), canonical encoding below p via `belowP` (`encrypt.go:86`, `:108-118`), `ecdh.X25519().NewPublicKey` (`:89`), then round-trips through `plugin.EncodeX25519Recipient` and `age.ParseX25519Recipient` to get an `*age.X25519Recipient` (`:95-103`). The level label is "taken on trust" (comment `encrypt.go:~64`).
- Key id: `KeyIDOf` requires 32 bytes (`digest.go:51`).

### Nonces and randomness
- No nonce is created in this package. age v1.4.0 reads `crypto/rand` for the file key, the payload nonce and the ephemeral X25519 key inside `age.Encrypt` (`encrypt.go:244`; age `age.go:157,168`, `x25519.go:70`). Ed25519 signing is deterministic (`sign.go:64-75`). `GenerateSigningKey` is the only function taking a reader.
- Consequence stated in code: same input gives a different ciphertext each time (`encrypt.go` Encrypt doc).

### Signatures
- `Sign` (`sign.go:66-75`): zero key refused, message over ceiling refused, then `ed25519.Sign`.
- `Verify` (`sign.go:152-167`): checks public key length first because `ed25519.Verify` panics on wrong size (`:153-154`), message ceiling (`:157`), signature length 64 (`:160`), then `ed25519.Verify` (`:163`). Which signatures beyond the listed refusals are accepted is whatever `crypto/ed25519.Verify` does; no further choice is made here.
- `CheckDigest` compares with `subtle.ConstantTimeCompare` after a length check (`digest.go:35-47`).

### Untrusted input (functions parsing or consuming attacker-controlled bytes)
- `Decrypt(ciphertext, identity)` (`encrypt.go:299-328`): non-empty and within ceiling (`:303-308`); `age.Decrypt` with the identity wrapped in `x25519Only` (`:309`); `x25519Only.Unwrap` refuses more than 64 stanzas or any stanza of type other than `X25519` before using the key (`:337-347`); `ErrRecipient` passes through (a code comment, `:310`, says only `x25519Only` can raise it; age returns identity errors other than not-this-identity unchanged, age `age.go:356-361`), every other age header error is replaced by a fixed `ErrDecrypt` (`:311-317`); payload read into a buffer pre-grown to `len(ciphertext)+MinRead` (`:319-321`), read errors become `ErrDecrypt` (`:321-323`); empty plaintext refused (`:324-326`). Armored input is not enabled (age.Decrypt is given the raw reader). Trailing data after the last chunk: the doc (`encrypt.go:294`) says refused; this is left to age (the dossier did not run the tests), and `encrypt_test.go:427-435` has cases of it.
- `ParseIdentity`, `NewVerifyKey`, `NewRecipient`, `KeyIDOf`, `Verify`, `CheckDigest`, `Sum` take external bytes; all fuzzed (see 4).
- Trust-entry bytes reach `NewVerifyKey`/`NewRecipient` from configuration files in the callers listed above.

## 3. Invariants the code relies on

1. The intent is that every error path returns a zero value (no partial result): doc `crypto.go:5-8`. Tests assert it for many cases (messages "came with the error", e.g. `encrypt_test.go:240,287,314,334,392,598`; `fuzz_test.go:176,205,239`); whether every path is covered was not checked.
2. The intent is that errors do not carry key, ciphertext or plaintext bytes (`crypto.go:5-8`; `encrypt.go:161-163`, `:315-316`). Some errors wrap an error from age or `crypto/ecdh` unchanged (`encrypt.go:91,97,101,146,180,184,246,249,252`); what those texts can contain was not checked here. Tests: `encrypt_test.go:515,533`.
3. Route HIGH accepts only HIGH recipients (`encrypt.go:275`); every route needs at least one recipient of its own level (`:285-287`); no key twice (`:278-281`); 1 to 64 recipients (`:265`); unknown route refused (`:262`). The route and each recipient's level come from the caller; the code cannot detect a HIGH transfer presented as LOW or a LOW key configured as HIGH (comment `encrypt.go:224-226`). AGENTS.md rule 8 relies on this being done by callers.
4. Recipient public keys are canonical (below p) so the bytes age binds equal the bytes written (`encrypt.go:82-88`). Low-order recipient points are refused only indirectly: by `age.Encrypt` returning an error, which the code maps to `ErrRecipient` (`encrypt.go:244-246`; doc at `:65`). That every low-order encoding makes age fail is shown only for the three inputs of `encrypt_test.go:321`.
5. Ed25519 `VerifyKey` must come from trusted configuration, never from the data being verified (`sign.go:105-107`).
6. The code leaves to age: AEAD payload chunking and authentication, header MAC, rejecting trailing data, and (through Go's `crypto/ecdh`) rejecting an all-zero X25519 shared secret. Tests that feed trailing data are at `encrypt_test.go:427-435`; none of this was run for the dossier. The stanza-type and stanza-count checks are the wrapper's own (`encrypt.go:337-347`). These are not re-implemented here (`crypto.go:2-3`).
7. `Decrypt` plaintext length is assumed smaller than the ciphertext, which "bounds" the buffer (comment `encrypt.go:318`); the code uses `bytes.Buffer.ReadFrom`, which has no explicit cap other than the stream ending.
8. `*age.X25519Identity` and `ed25519.PrivateKey` (a mutable slice) are held inside closures and handed out only as copies or text (`Seed`, `SecretText`, `sign.go:79-85`); `fmt` hiding relies on `Format` methods and function-typed fields (`sign.go:24-27`).
9. Deprecated age calls are used on purpose, marked `//nolint:staticcheck` with the reason "keys stay X25519 until D-19 is decided" (`encrypt.go:95`, `:99`, `:144`).
10. By the test control, `crypto/ed25519.Verify` accepts a forged signature (R the identity point, s zero) under each of the 14 small-order encodings (test `sign_test.go:183-214`); `NewVerifyKey` refuses those 14 encodings at construction (`sign.go:117-148`); whether the list is complete is question 4.

## 4. What tests and fuzz tests cover, and what they do not

Covered (test names, file:line of the func):
- Digests and key ids: digest_test.go:28 (ceiling equals contract), :43 refusals, :67 sizes; golden digests vectors_test.go:381, :493.
- Signing: sign_test.go:26 (given randomness used), :55 sizes, :65 key forms, :85 zero keys, :101 refusals, :183 small-order keys (14 encodings, control showing the library accepts a forgery), :217 byte copying, :245 not printed; golden keys/signatures vectors_test.go:233, :250, :295, :345.
- age: golden vectors written by an age binary v1.3.2 (testdata/age-vectors.json note) open with recipients' golden keys (encrypt_test.go:135, :166); route rules :186; recipient count :247; recipient forms :266; low-order recipients (zero, one, p-1) :321; copying :340; sizes :360; ceilings :375 (empty, above, a plaintext of exactly the ceiling that is refused because its ciphertext is larger, a near-ceiling round trip); damage :408; other forms :464; errors quote nothing :515 and carry no plaintext :533; identity text :549; identity not printed :608; golden package ciphertexts and mismatches vectors_test.go:542, :570.
- Printing secrets under many fmt verbs and as slog text: secrets_test.go:75 (`neverShows`) with a control test at :89 (`TestSecretFormsAreSeen`); the verb and form lists are in that file and were not enumerated here.
- Random: random_test.go:12, :20, :32.
- Fuzz tests (fuzz_test.go): FuzzSum:17, FuzzCheckDigest:28, FuzzKeyIDOf:42, FuzzNewSigningKey:58, FuzzNewVerifyKey:77, FuzzVerify:109, FuzzNewRecipient:131, FuzzParseIdentity:166, FuzzDecrypt:188 (output is refused or one of the known plaintexts), FuzzEncrypt:217 (the test is written to assert that a HIGH package does not open with the LOW key; it was not run). The AGENTS.md convention asks for one per exported function that parses untrusted input; the preparer's reading found one for each such function, not checked by a tool; `GenerateIdentity`, `Random`, `Sign`, `Seed` have no fuzz test of their own (`Sign` is called inside `FuzzVerify`).
- Callers: tests/acceptance/ (tests/acceptance/ageopen/ageopen.go, opener_test.go, others) decrypt packages with standard `filippo.io/age` per AGENTS.md rule 7 exception; this is independent of the wrappers.

Not covered, or not shown by anything in the tree:
- No measurement of coverage or mutation score was run for this dossier. D-28 and D-29 set floors (Provisional); the result is unknown to the preparer.
- Fuzz tests have no stated run duration or corpus in the repository beyond the seeds in the test code; whether CI runs them beyond the seed corpus was not checked.
- Constant-time behaviour: nothing tests timing, for `CheckDigest` or anything else. `CheckDigest` calls `subtle.ConstantTimeCompare` (`digest.go:43`) after a length check that returns early (`digest.go:35-47`).
- Interoperability only with age v1.3.2 vectors and age v1.4.0 at run time; no other age implementation.
- Memory handling: no zeroization of seeds, identity text or plaintext buffers exists in the code (none seen); `Seed()` and `SecretText()` give out copies without any tracking.
- Behaviour when `crypto/rand` fails: `GenerateIdentity` and `Encrypt` surface age's error; no test forces it (age's randomness cannot be injected).
- Large-input memory use: `Encrypt` builds the whole ciphertext in a `bytes.Buffer` (`encrypt.go:243-257`; `Encrypt` also checks the plaintext against the ceiling first, `:240`); `Decrypt` buffers the whole plaintext; up to 64 MiB each, with no streaming. No test measures peak memory.
- Hybrid post-quantum recipients, SSH, scrypt, plugin recipients: refused by design (`encrypt.go:59-62` doc, `:342`); tested as refusals only.
- The `mtls/` and `samples/` sub-packages have their own tests not described here.

## 5. Decisions the package rests on (docs/DECISIONS.md)

- D-19 Key provisioning and rotation, Provisional (line 33). Owner, 2026-12-12: hybrid post-quantum age recipients (ML-KEM-768 with X25519, age v1.4.0) are the direction; "X25519 stays what the code does until a task, a contract change and a person's cryptographic review say otherwise". Production key scheme is not designed. The sample modules in `samples/` are for trying the choice.
- D-08 Maximum transfer size, Provisional (line 22): 64 MiB; `ParserCeiling` equals it (`crypto.go:30-32`; test digest_test.go:28). D-08's text says the contract's ceiling equals D-08; the 64 MiB itself is only Provisional.
- D-16 LOW-to-HIGH encryption compatibility, Provisional (line 30): SOURCE encrypts promotable LOW packages to both recipient sets. `Encrypt` accepts both, does not decide (`encrypt.go:216-222`).
- D-40 System design / whether HIGH may go through LOW infrastructure as ciphertext, Provisional (line 49): Design 1 stays; rule 8 unchanged. Relevant to what `Encrypt`'s route checks are for.
- D-01 Final CDS architecture and D-03 are Provisional context; D-13 (exact HIGH/LOW handling policies) is Open and is where which-is-HIGH would be defined.
- Task record T-010 (`tasks/tasks.toml:91-97`): "Wrappers reproduce every crypto golden vector". Later changes T-251 (v1.4.0 taken, X25519 kept, deprecated calls marked; 5dfadc3, #113) and T-252 (samples; 6d85b51, #122) are in the git log of the directory. T-250 is a Renovate task, not a crypto change. docs/requests/D-19.md exists on origin/main; the head commit 9c57a4e is "D-19: request on naming the recipient key in the label".

## 6. Questions a reviewer should ask

1. Does it matter that age's randomness (file key, nonces, ephemeral X25519 key) is outside the package's control and cannot be injected or audited here?
2. Is the age v1.4.0 X25519-only path, called through functions marked deprecated, an acceptable interim given D-19, and what is the upgrade path to hybrid recipients (stanza type constant at `encrypt.go:30`, check at `:342`; recipient size 32 bytes at `digest.go` constants)? KeyID and `PublicKeySize` assume 32-byte keys everywhere.
3. `newIdentity` and `NewRecipient` derive raw public key bytes by decoding age's text and re-encoding. Is that round-trip check (`encrypt.go:177-190`, `:95-103`) enough, and is the hand-written base32 alphabet (`:177`) right?
4. Is `smallOrder` complete (`sign.go:135-148`)? It lists encodings by hex; the argument is in the comment. Should mixed-order points or non-canonical y values other than those listed be considered? Is relying on stdlib `ed25519.Verify` semantics (cofactor, malleability of S, non-canonical R) acceptable for the contract, and does any other implementation (e.g. a non-Go verifier) have to agree?
5. `belowP` (`encrypt.go:108-118`) refuses non-canonical X25519 encodings for recipients but `Decrypt` side keys come from age. Is that asymmetry intended?
6. Does the `x25519Only` wrapper (`encrypt.go:330-347`) run before age tries the key for every stanza, and does age v1.4.0 apply any other checks (header size, stanza count, scrypt work factor) before reaching `Unwrap`? What does age do with an unknown "grease" stanza the wrapper now rejects?
7. `Decrypt` buffer sizing and memory: is a 64 MiB plaintext in memory acceptable, and could `ReadFrom` ever return more than the ceiling (`encrypt.go:318-321`)? Note that the ceiling is checked on ciphertext only.
8. Route checks depend on caller-supplied levels. Which code constructs `Recipient` from trust entries, and is the purpose-to-level mapping (`encrypt.go:68-75`) consistent with the trust entries those callers read (internal/routing/recipients.go:53, cmd/transferctl/config.go:161)?
9. `Seed()` and `SecretText()` hand out secrets; who calls them (cmd/transferctl/devinit.go), how are the results stored, and is secret-printing protection (function-typed fields and `Format`) sufficient for logging, JSON encoding, `reflect`, or panics?
10. Is the `Random()` accessor (`random.go:14`) used only at program start, as documented? Callers listed in section 1 pass it down as `io.Reader`; should tests be prevented from using it?
11. Error classification: `Decrypt` maps every age header error to `ErrDecrypt` and a read error to `ErrDecrypt`; do callers distinguish a wrong-recipient file from a damaged one, and does that leak anything useful (an oracle) to a party who can submit ciphertexts?
12. Is a SHA-256 truncated to 16 bytes as key id (`digest.go:54-55`) acceptable for the contract's trust-entry lookups, and is key id ever used as an authenticator rather than a label? (D-19 request docs/requests/D-19.md concerns naming the recipient key in the label.)
13. What fuzzing duration and corpus does the reviewer want before sign-off, given tests list only seed inputs (fuzz_test.go) and no CI fuzz time was verified?
