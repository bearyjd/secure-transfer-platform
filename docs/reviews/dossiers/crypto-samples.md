# Review dossier: internal/crypto/samples

**THIS IS NOT A REVIEW.** It is a list of facts with file:line, made to help a
human cryptographic reviewer. It says nothing about whether any code is secure
or correct. Nothing here was executed: no Go toolchain was available in the
preparing environment, so no test, fuzz or build result is reported. Line
numbers are from origin/main at 9c57a4e (the package arrived in 6d85b51, T-252,
#122). Paths are relative to `internal/crypto/samples/` unless they start with
`internal/` or `docs/`.

Files: `samples.go` (interfaces, errors, Policy), `registry.go`, `ed25519.go`,
`mldsa.go`, `hybrid.go`, `x25519.go`, `samples_test.go`,
`samplestest/conformance.go`. Only the two Signer modules (Ed25519, ML-DSA-65)
and the conformance suite were asked for; the cipher modules are included
where they share code or checks.

## 1. What it does

- Defines two small interfaces: `Cipher` (seal/open) at `samples.go:144` and
  `Signer` (new key, sign, verify) at `samples.go:166`. Keys, recipients and
  verify keys are tagged with a module name (`samples.go:131-163`);
  `checkModule` (`samples.go:175`) maps a tag to nil / `ErrKey` (empty tag) /
  `ErrWrongModule`.
- `ed25519` module (`ed25519.go`): wraps `internal/crypto` `SigningKey` and
  `VerifyKey`. Claims StrengthBits 128, not post-quantum (`ed25519.go:30`).
- `ml-dsa-65` module (`mldsa.go`): wraps Go stdlib `crypto/mldsa`, parameter
  set ML-DSA-65, deterministic signing, fixed context string `stp-samples-v0`
  (`mldsa.go:15`, `:66`, `:91`). Claims 192 bits, post-quantum
  (`mldsa.go:40`).
- Hybrid cipher (`hybrid.go`): age v1.4.0 ML-KEM-768 + X25519 recipients.
  X25519 cipher (`x25519.go`): wraps `internal/crypto` on route LOW only
  (`x25519.go:53`, `:59`; see 2.4).
- `Registry` (`registry.go:19`): name-keyed maps; `Default` registers the four
  modules (`registry.go:31`); `Cipher`/`Signer` return a module only if its
  self-declared `Info` meets a `Policy` (`registry.go:83`, `:92`,
  `samples.go:125`). `Slots()` records one unfilled slot, a non-lattice
  signature (`registry.go:47`).
- Package comment states: no program imports it, unreviewed, not for production,
  routes not modeled, not for HIGH transfers (`samples.go:5-8`, `:69-71`). A
  repo-wide grep finds importers only in the package's own tests and
  `samplestest`.

## 2. Where it handles keys, nonces, signatures or untrusted input

No nonce is chosen anywhere in this package. ML-DSA signing is deterministic
(`mldsa.go:66`); Ed25519 signing is documented as deterministic
(`internal/crypto/sign.go:64-65`); `samples.go:62-64` says age reads
`crypto/rand` itself, and what age does with it was not examined.

### 2.1 Key generation and randomness
- Ed25519 key: `ed25519.go:34` calls `crypto.GenerateSigningKey(s.random)`,
  which reads `SeedSize` bytes from the reader (`internal/crypto/sign.go:53-62`);
  nil reader gives `ErrKey` there. The reader is injected at `NewEd25519`
  (`ed25519.go:15`).
- ML-DSA key: nil reader refused (`mldsa.go:44`); seed buffer sized with
  `mldsa.PrivateKeySize` (`mldsa.go:47`), read with `io.ReadFull`
  (`mldsa.go:48`), then `mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)`
  (`mldsa.go:51`); the library error is replaced by `ErrKey` (`:53`).
  Whether `PrivateKeySize` is the seed size is a stdlib fact the reviewer can
  confirm; this package relies on it.
- Hybrid and X25519 identities cannot take injected randomness:
  `age.GenerateHybridIdentity()` (`hybrid.go:42`),
  `crypto.GenerateIdentity()` (`x25519.go:36`, which calls the deprecated
  `age.GenerateX25519Identity`, `internal/crypto/encrypt.go:144`). Stated in
  `samples.go:62-64`.
- `Default(random)` passes one reader to both signers (`registry.go:36`).

### 2.2 Private key holding and printing
- Private keys are held in a `func()` closure field (no comment says why):
  `ed25519.go:19`, `mldsa.go:27`, `hybrid.go:27`, `x25519.go:21`. Each type
  has a `Format` printing a fixed word (`ed25519.go:25`, `mldsa.go:33`,
  `hybrid.go:33`, `x25519.go:27`).
- Key types are unexported; a signing key is accepted only if it is the exact
  Go type `*ed25519Key` / `*mldsaKey` (`ed25519.go:42`, `mldsa.go:59`). A
  matching `Module()` string on a foreign type still gives `ErrKey`
  (`identityKeyError`, `ed25519.go:68-73`, calls `checkModuleOrWrong`,
  `x25519.go:89`).
- Error text: library errors are dropped or replaced with a package error at
  `mldsa.go:53`, `:68`, `:83`, `:92` and `hybrid.go:62`, `:107`; the comments
  at `hybrid.go:59` and `:106` give quoting of input as the reason. Other
  library errors are wrapped with `%w` (`hybrid.go:44`, `:82`, `:85`;
  `mldsa.go:49`).
  The Ed25519 module wraps the `internal/crypto` error with `%w`
  (`ed25519.go:36`, `:48`, `:59`, `:62`).

### 2.3 Signatures and verify keys (untrusted input)
- `Ed25519.Verify` (`ed25519.go:53`): module tag check (`:54`), then
  `crypto.NewVerifyKey(AlgEd25519, key.Bytes)` which checks length and compares
  against seven listed small-order encodings (`internal/crypto/sign.go:117-128`,
  `:135-148`),
  then `vk.Verify`, which checks key length, message <= `ParserCeiling`
  (64 MiB, `internal/crypto/crypto.go:32`), signature length, then
  `ed25519.Verify` (`sign.go:152-167`). Signature acceptance is whatever Go's
  `crypto/ed25519.Verify` accepts.
- `ML-DSA.Verify` (`mldsa.go:73`): tag check (`:74`); exact public-key length
  (`:78`); `mldsa.NewPublicKey` (`:81`); message ceiling (`:85`); exact
  signature length (`:88`); `mldsa.Verify` with `Options{Context:
  mldsaContext}` (`:91`). The failures return `ErrWrongModule`/`ErrKey` (tag),
  `ErrKey`, `ErrTooLarge` or `ErrSignature`. Both signers check in the same order: key, message ceiling,
  signature length, then the library verify.
- `Sign` (Ed25519, `ed25519.go:41`; ML-DSA, `mldsa.go:58`): type assertion,
  ceiling check (ML-DSA at `:63`, Ed25519 inside `crypto.Sign`,
  `internal/crypto/sign.go:71`), then sign. ML-DSA uses `SignDeterministic`
  (`mldsa.go:66`), so the same key and message give the same signature; the
  context string is a constant shared by every key and use (`mldsa.go:15`).
- No small-order or weak-key analogue exists for ML-DSA in this package; it
  relies on `mldsa.NewPublicKey` validation.
- `VerifyKey.Bytes` is a caller-owned slice and is passed through; Ed25519
  copies it in `NewVerifyKey`; ML-DSA's `NewPublicKey` copying behaviour is the
  library's. The contract promises results share no memory with arguments
  (`samples.go:60-61`); `Verify` returns only an error.
- `VerifyKey()`: Ed25519 via `VerifyKey().Bytes()` which clones
  (`sign.go:88-95`, `:170-172`); ML-DSA via `PublicKey().Bytes()`
  (`mldsa.go:31`), whose copying behaviour is the library's and was not
  checked.

### 2.4 Cipher input (included because it shares the contract)
- Hybrid `Seal` (`hybrid.go:49`): recipient count 1..`MaxRecipients` (64,
  `internal/crypto/encrypt.go:25`), tag check, `age.ParseHybridRecipient` on
  untrusted text (`:60`), duplicates by `parsed.String()` (`:64`), plaintext
  size checks (`:70-75`), then `age.Encrypt` directly (`:77`), then a
  ciphertext ceiling check (`:87`). It does not
  call `crypto.Encrypt`, so none of that function's route logic applies.
- Hybrid `Open` (`hybrid.go:93`): ciphertext 1..`ParserCeiling` bytes, then
  `age.Decrypt` with identity wrapper `hybridOnly` (`:104`, `:123-136`) which
  rejects more than `MaxRecipients` stanzas or any stanza type other than
  `mlkem768x25519` before unwrapping. The whole payload is read to a buffer
  (`:112`); success needs non-empty output (`:115`). Any `age.Decrypt` error is
  reported as `ErrDecrypt` (`:107`), so an `ErrRecipient` from `Unwrap` is not
  surfaced.
- X25519 `Seal` (`x25519.go:43`): hex-decodes `Text` (`:49`), builds
  `crypto.NewRecipient(PurposeRecipientLow, AlgX25519, raw)` (`:53`), calls
  `crypto.Encrypt(crypto.LevelLow, ...)` (`:59`). `Open` calls
  `crypto.Decrypt` (`:71`). The same stanza/size rules live in
  `internal/crypto/encrypt.go:299-340`.

### 2.5 Registry
- `AddCipher`/`AddSigner` (`registry.go:57`, `:69`): refuse nil interface,
  empty name, `Info().Name != Name()`, duplicate name; the refusal reuses
  `ErrKey`. A typed nil pointer in an interface is not caught by `c == nil`.
- The maps have no lock (`registry.go:20-21`); concurrent Add and lookup is a
  data race. `CipherNames`/`SignerNames` order is map order (`registry.go:106`).
- Selection trusts the module's own `Info()` (`registry.go:85`, `:94`);
  `Info` values are literals (`ed25519.go:30`, `mldsa.go:40`,
  `hybrid.go:36`, `x25519.go:30`) and are documented as unverified claims
  (`samples.go:97-99`).

## 3. Invariants the code relies on

1. `internal/crypto` does what it documents (small-order Ed25519 key list,
   64 MiB ceiling, 64 recipients, one-stanza-type rule); this package adds
   no separate check for Ed25519 beyond tag and Go type (`ed25519.go:42-54`).
   That reliance is not checked here.
2. A key/recipient/identity/verify-key is valid for a module only if its tag
   equals the module name and, for private keys, its Go type is the module's
   own unexported type (`samples.go:175`, `ed25519.go:42`, `mldsa.go:59`).
3. `mldsa.PrivateKeySize` equals the seed length accepted by
   `mldsa.NewPrivateKey` for ML-DSA-65 (`mldsa.go:47-51`).
4. `crypto/mldsa` and `age` reject malformed keys/signatures/headers without
   panicking; this package pre-checks lengths for ML-DSA (`mldsa.go:78`,
   `:88`) but not for the hybrid recipient text beyond `age`'s parser.
5. The code relies on age bounding plaintext by ciphertext size (comments
   `hybrid.go:109`, `internal/crypto/encrypt.go:318`) and, for X25519, on
   nothing being accepted after the last chunk (doc comment
   `internal/crypto/encrypt.go:294`). No comment in `hybrid.go` says the same
   of hybrid files; only the one-appended-byte test (`conformance.go:192`)
   touches it. The Ed25519/ML-DSA signing path has no analogue.
6. `SignDeterministic` with a fixed context is acceptable for this use
   (`mldsa.go:66`); nothing in the file discusses hedged signing.
7. Randomness readers passed to `NewEd25519`/`NewMLDSA65` are cryptographically
   strong outside tests (`internal/crypto/sign.go:50-52` comment; nothing in
   `samples` enforces it).
8. Callers use only the registry and interfaces, not modules by type
   (`registry.go:16-18`); no production caller exists yet.
9. Verify keys come from trusted configuration, not from the data verified
   (`internal/crypto/sign.go:103-110` comment); the samples do not model
   key distribution, key ids or algorithm negotiation.
10. Messages are signed as raw bytes with no domain separation for Ed25519 in
    this package; ML-DSA uses the context at `mldsa.go:15`. Both are visible
    in the code, not discussed in a comment for Ed25519.

## 4. What the tests and fuzz tests cover, and what they do not

Cover (read from the code; not run):

- `samples_test.go:15-29`: each of the four modules runs the conformance
  suite against the other module of its kind (`CheckCipher` for X25519 and
  hybrid, `CheckSigner` for Ed25519 and ML-DSA-65).
- `CheckSigner` (`samplestest/conformance.go:208-309`): Name/Info shape (`:215`);
  fresh keys and tags (`:227`); fmt prints the fixed word under four verbs
  (`:230`); round trip, input not changed, empty message allowed (`:236-250`);
  other key, other message (one `!` appended), no signature -> `ErrSignature`;
  zero key, 3-byte key, nil signing key -> `ErrKey` (`:253-259`); a key and a verify key of
  the other module -> `ErrWrongModule`; the other module's signature and key
  not accepted (`:260-282`); for every byte of the signature, a flip of its lowest
  bit (`^= 0x01`); every truncation; one appended byte; and for every byte of
  the verify key, a flip of its lowest bit: all required to be rejected
  (`:285-308`).
- `CheckCipher` (`:44-204`): round trip, sizes 1, 2, 65536, 65537, 200000,
  two recipients, duplicate/zero/too many (65)/exactly 64 recipients,
  unparseable text, empty plaintext, wrong identity, nil identity, empty
  ciphertext, other module's identity/recipient/ciphertext, a lowest-bit flip
  of every byte (`^= 0x01`, `:184`), every truncation, one appended byte, payload change in a 200000-byte file.
- `samples_test.go`: ciphers refuse each other's files (`:33`); plug-in of a
  wrapper module (`:126`); Policy table (`:156`); foundations declared
  (`:189`); slot stays open (`:205`).
- Fuzz: `FuzzOpen` (`samples_test.go:221`) feeds arbitrary bytes to the
  X25519 and hybrid `Open`, checking result/err exclusivity and that success
  happens only for the two seed ciphertexts. `FuzzVerify` (`:247`) feeds
  arbitrary signature, message and key bytes to both Verify functions with
  fixed-seed keys (`:250-251`) and fails only if a signature other than the two
  seeds is accepted.

Do not cover (facts about what is absent from the files):

- No known-answer or published test vectors for Ed25519, ML-DSA-65, ML-KEM or
  the hybrid; no cross-implementation check.
- `ErrTooLarge` is never tested: `grep -c ErrTooLarge` gives 0 in both
  `samplestest/conformance.go` and `samples_test.go`. The 64 MiB boundary on
  Sign, Verify, Seal and Open is untested here although the contract states it
  (`samples.go:30-31`, `:48-49`, `:52`).
- `FuzzVerify` asserts only "no acceptance of unseen signature"; it does not
  assert no panic on its own beyond the fuzz engine's, does not fuzz the
  `Module` tag, and its message argument is fuzzed but the seeds sign only
  `"synthetic"`, so acceptance of a valid signature for a different message
  is not asserted. A check that a changed message is rejected exists only in
  the table-style suite (`conformance.go:254`).
- `Seal` untrusted text (`hybrid.go:60`, `x25519.go:49`) has no fuzz test
  although AGENTS.md requires one for exported functions that parse untrusted
  input (the conformance suite tests one fixed bad string, `conformance.go:131`).
- No test for ML-DSA context mismatch (a signature made under another context),
  determinism of signatures, or reuse of one key across modules.
- No test in this package of key generation with a short or failing reader, or
  with a nil reader (`mldsa.go:44`). `internal/crypto/sign_test.go:41-52`
  tests that for `crypto.GenerateSigningKey` (`sign.go:53`) itself.
- No concurrency test of the registry; no test that a typed-nil module is
  refused by `Add*`.
- Fuzz seeds for key use fixed byte readers of 7s and 9s (`samples_test.go:250-251`),
  not the production source.
- Tamper tests flip only the lowest bit of each byte (`^= 0x01`); no test for
  signature malleability beyond that, and no test of non-canonical encodings
  other than via those flips.
- Tests were not run for this dossier (no `go`); CI status was not checked.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- **D-19** (Key provisioning and rotation), Provisional, `docs/DECISIONS.md:33`:
  hybrid post-quantum age recipients are the chosen direction; nothing on main
  uses them; X25519 stays what the code does and the fallback; the T-252
  samples are "for trying the choice; the owner will replace them with better
  ones" (the record still calls them "not merged"; they are on main); the
  production scheme is not designed. The earlier position it keeps is
  "subject to a person's cryptographic review". Package comment cites it (`samples.go:9-10`,
  `hybrid.go:22`).
- **D-40** (HIGH through LOW infrastructure), Provisional, `DECISIONS.md:49`:
  the record says Design 1 stays in force and AGENTS.md rule 8 is unchanged;
  `samples.go:69-71` says the samples model no routes, call
  `crypto.Encrypt` on route LOW and must not carry a HIGH transfer.
- No decision selects ML-DSA-65 or any signature other than Ed25519; the
  comment says so (`mldsa.go:17-21`). I did not find a D-record that covers
  signature algorithm choice; I did not read every record (grep for
  Ed25519/ML-DSA/signing in DECISIONS.md returned nothing).
  `docs/requests/D-19.md` ("Left open: the signature scheme (receipts use
  Ed25519 today)", `docs/requests/D-19.md:57`) says it is open.
- `docs/requests/T-252.md` is the owner-facing description and lists what a
  person should look at; `docs/requests/D-19.md` is the request behind D-19; its section
  "Request of 2026-12-14" (added in 9c57a4e) asks whether labels should name
  the recipient key and records a recommendation of no change. Nothing
  about it is in this package.
- The StrengthBits and PostQuantum values are claims from library
  documentation, unverified (`samples.go:97-99`, `mldsa.go:38-39`).

## 6. Questions the reviewer should ask

1. ML-DSA: is `mldsa.PrivateKeySize` the seed length for `NewPrivateKey`
   (`mldsa.go:47`)? Is `SignDeterministic` with a fixed context appropriate,
   or should signing be hedged? Is one context string for every key and
   purpose (`mldsa.go:15`) acceptable, and is the Ed25519 module's lack of
   one a problem for any future hybrid or shared-key use?
2. Both signers parse the key first, then check message size, then signature
   length (`ed25519.go:54-62` with `internal/crypto/sign.go:117-166`;
   `mldsa.go:78-91`). Does any ordering change an error class a caller may
   depend on?
3. Does `crypto/mldsa.Verify` accept only canonical signatures, and does the
   single-bit-flip test (`conformance.go:286`) say anything about
   strong unforgeability beyond the library?
4. Is a library-level "ErrKey" for every `NewPrivateKey` failure
   (`mldsa.go:53`) hiding a distinguishable condition?
5. Hybrid: `Open` maps every age failure to `ErrDecrypt` (`hybrid.go:107`),
   dropping the `ErrRecipient` of `hybridOnly`. Intended? The contract allows
   either (`samples.go:41`).
6. Hybrid `Seal` calls `age.Encrypt` directly and never `crypto.Encrypt`
   (`hybrid.go:77`), so route and level checks do not apply. Is that right for
   a sample, given rule 8 of AGENTS.md?
7. Duplicate-recipient detection uses the string form (`hybrid.go:64`); can
   two distinct strings denote the same key?
8. Info claims: is 128 bits right for the hybrid and 192 for ML-DSA-65, and
   should Policy trust a module's self-description (`registry.go:85`)?
9. Should registry operations be safe for concurrent use before any caller is
   added? Should `Add*` refuse typed-nil values?
10. The tests have no known-answer vectors, no `ErrTooLarge` test and no fuzz of
    recipient text. Which of those does the reviewer want before this is
    treated as reviewed?
11. A Go toolchain was not available to this dossier's author: confirm the
    suite and fuzz targets actually pass on the pinned Go (`go.mod:3` says
    `go 1.27.0`; comments cite Go 1.27.5, `registry.go:43`, `:51`).
12. Where should key and algorithm identification (key ids, algorithm tags in
    signed objects) come from for a mixed Ed25519/ML-DSA/hybrid scheme? The
    samples do not model it (D-19: production scheme not designed).

(No claim is made that any item above is a defect.)
