# Review dossier: tools/refdecode.py, tools/test_refdecode.py, tools/rulecheck (crypto import rule)

**THIS IS NOT A REVIEW.** It is a list of facts with file:line, made to help a
human cryptographic reviewer. It does not say that anything is secure, correct
or fit for use, and it was not tested beyond reading the code. Where it says
"the code does X" it means the lines cited do X.

Basis: origin/main at 9c57a4e0a89a76e191ebc2e338a25860a419e478. All line numbers are for that commit (the cited files are byte-identical at origin/main ea7ede5). All paths relative to the repository root. Synthetic data only.

## 1. What it does

### tools/refdecode.py (1008 lines)
- A decoder, in Python standard library only, of the shared records of docs/PROTOCOL.md. It cross-checks the golden vectors in tests/fixtures/vectors (refdecode.py:1-16, 29). The header says "Nothing cryptographic is implemented here" (:13-14): SHA-256 is hashlib; Ed25519 verification is delegated to /usr/bin/openssl.
- The header says it is not a verifier of appliance data: no policy, clock, replay or configured size limit (:16-17).
- Parts: CBOR parser and deterministic re-encoder (parse :125, encode, decode_item :259); signature envelope (verify_signed :618); per-record field specs and cross-field rules (RECORDS table, check_record); promotion bundle checks P1 to P9 (check_bundle :667); a reader of the vectors' diagnostic notation (parse_diag :699); vector file loading and trust-list loading (load :782, load_trust :808); a runner (check_directory, main :986).
- Run by `make verify`: Makefile:351-352 (decoder) and :372 (its tests).
- openssl is called by absolute path with an emptied environment apart from OPENSSL_CONF=/dev/null (:30, :301).

### tools/test_refdecode.py (1828 lines)
- Python unittest tests of the decoder. Offline. Signing keys are made per run with `openssl genpkey` (test_refdecode.py: helper :622-624, Signer :627-646, the genpkey call :632); random inputs come from `random.Random` with fixed seeds (:207, :212, :281, :1593).

### tools/rulecheck (Go; lint.go, main.go, rules.go, judged.go, retry.go, hidden.go, holding.go, testmain.go, plus tests)
- `go run ./tools/rulecheck lint` is run from Makefile:360. Its rule "crypto-outside-internal-crypto" (AGENTS.md rule 7) reports an import of a cryptography package in any Go file outside internal/crypto/ (lint.go:140-165; documented main.go:30-39).
- Import classes: isCryptoImport (lint.go:56-68) lists "crypto", "golang.org/x/crypto", filippo.io/{age,bigmod,edwards25519,hpke,keygen,mlkem768,nistec}, github.com/cloudflare/circl, github.com/ProtonMail/go-crypto, each matched as the path or a subpath.
- Exception under tests/acceptance/: standard-library crypto and exactly `filippo.io/age` (not subpackages) (lint.go:70-81, :144-155; reason in a comment at :77-79: plugin runs other programs; request docs/requests/T-040.md, T-012.md named in main.go:34-38).
- Files read: every .go file under the root except directories starting with "." or "_" and "testdata", "vendor" (skipDir lint.go:49-52; sourceFindings :95-135, ImportsOnly parse), plus files of packages `go list` reports that the walk did not read (importedFindings :205-237).
- The other rules in the package (test-skip, test-retry, test-network, "judged" comparison of acceptance tests with a base) are not crypto rules; they are outside this dossier except where noted in section 5.

## 2. Where it handles keys, nonces, signatures or untrusted input

### Keys
- Key type: refdecode.py:276 (`Key`: appliance_id, purpose, kid, public_key). `key_id` = first 16 bytes of SHA-256 of the public key (:283-284).
- Trust list loading: refdecode.py:808-826. Checks: non-empty list (:809), members exactly the four names (:813), hex lowercase (unhex :802), purpose must be one of the signing purposes (:816-818), 32-byte key and kid = key_id (:819-820), small-order refusal (:821-822), duplicate kid refusal (:824-825). Not checked here: that the public key decodes to a point on the curve, or is canonical.
- SMALL_ORDER set of seven encodings, sign bit cleared before lookup: refdecode.py:65-75 and :821. The comment says openssl accepts a signature made with no private key under such a key.
- Algorithm per purpose: ALGORITHMS (:420-422) gives "x25519" for recipient-high and recipient-low. Entries in the appliance record: key_entry_rules (:446-451) require algorithm matches purpose and kid = key_id(public_key). X25519 keys are only length- and kid-checked (KEY_FIELDS :462-463, 32 bytes); no low-order check on them.
- Who may sign what: SIGNERS (:52-57); which role owns/trusts which purposes: ROLES (:425, used by appliance_rules).
- Private keys: none in refdecode.py. In the tests, private keys are generated per run in temporary directories: test_refdecode.py:627-632 (Signer.__init__ makes a mkdtemp directory under `tmp` at :631 and genpkey writes private.pem into it at :632; cleanup is by the test's caller, not examined here).

### Nonces
- The decoder handles none. Ciphertext is a byte string in PACKAGE field 3 and SEALED field 4 (RECORDS table), checked only for length and SHA-256 against the manifest (package_rules :477-479; sealed_rules :482-483). No decryption code was seen in refdecode.py, and a search of it for age, nonce, aead and decrypt found nothing.

### Signatures
- Envelope checks, verify_signed :618-645: tag 18 and four-item array; protected/payload/signature must be bytes; unprotected must be the empty map (:626); signature must be 64 bytes (:628); kid taken as the last 16 bytes of the protected bytes (:630); protected must equal the deterministic encoding of {1: -8, 4: kid} (:631); candidate keys = trust entries with that kid and a purpose allowed for the record type (:633); exactly one candidate or UNTRUSTED_KEY (:634-635); signed bytes = encode(["Signature1", protected, b"", payload]) (:637); verification (:638); payload decoded and field-checked only after the signature verifies (:640); signer's appliance must equal the record's field 3 (:641-642); a collection receipt's key purpose must match the collection route (:643-644).
- Verification call: ed25519_verifies :287-310. Needs 32-byte key, 64-byte signature, non-empty message else ToolError (:289-290). Writes key (DER prefix 302a300506032b6570032100 + key, :293), message and signature to files in a TemporaryDirectory (:292-297); runs `openssl pkeyutl -verify -pubin -keyform DER -inkey key -rawin -in message -sigfile signature` with timeout 60 s (:298-302). Only exit 0 + stdout exactly "Signature Verified Successfully\n" is True, and exit 1 + exactly "Signature Verification Failure\n" is False; anything else, a missing program or a timeout is ToolError (:303-310).
- Known-answer check before any vector: check_openssl :313-318 (RFC 8032 section 7.1 TEST 2, constants :77-82), run from main before check_directory (:992).
- Embedded signed records: embedded_signed :396-402 calls verify_signed recursively; package manifests and sealed authorizations.
- Bundle: check_bundle :667-696 derives manifest_digest = SHA-256 of the re-encoded embedded manifest item (:673) and compares digests (P1 to P9).
- Tests make signatures by openssl too: Signer.sign test_refdecode.py:636-646.

### Untrusted input
- Raw record bytes: decode :653-659 (size limit by record type first, :655-656; SIZE_LIMIT :48-49, CEILING = 67108864 :32). CBOR parse: parse :125-219 (reads exactly one item; depth limit MAX_DEPTH 8 :34, :170; indefinite lengths set `outside` to reject later, :181; invalid UTF-8 in text strings, :161). Canonical check by re-encoding and comparing bytes: decode_item :259-271. Length fields are checked with take() against remaining data (:133-138). Array and map items are read by `[item(...) for _ in range(n)]` loops (:191, :193) whose iterations each read from the input; what this means for resource use was not measured.
- Field checks: uint/byte_string/matching/one_of/text_128/uuid7 etc. (:333-380), check_fields :590-600 (unknown or non-integer key, missing required key; fields are then decoded in key order).
- Embedded record sizes: check_size :405-408 (re-encodes the embedded value).
- Vector files (JSON, hex, diagnostic notation) are treated as input too: load :782-789 (rejects duplicate keys and NaN/Infinity constants, RecursionError caught), members :792-799, unhex :802-806, parse_diag :699-779 (regex tokenizer DIAG_TOKEN :691-696; integer width limits; depth limit; duplicate-key refusal). These are test-fixture inputs, not appliance data.
- Command line: main :986-1004 takes an optional directory path; no other input.

### tools/rulecheck
- Untrusted input: the Go source files of the tree under check. They are parsed (go/parser, ImportsOnly) and import strings unquoted (lint.go:150-152). Also runs `go list` as a subprocess (lint.go:286 exec.CommandContext "go"). No keys or signatures are handled.

## 3. Invariants the code relies on (as written; not verified here)

1. The `openssl` at /usr/bin/openssl in the toolchain image is assumed to answer Ed25519 verification correctly, including on non-canonical S or R encodings and keys it accepts; this is only spot-checked by one known answer in both directions (refdecode.py:313-318). docs/requests/T-222.md states openssl and Go's crypto/ed25519 were not compared on unusual signature encodings.
2. Every public key in a trust list is a 32-byte string not in the seven small-order encodings (refdecode.py:819-822). Other weak or non-canonical encodings are not excluded by the decoder itself.
3. A kid is 16 bytes of SHA-256 of the public key and is unique within a trust list (:819-820, :824-825); verify_signed relies on that, rejecting zero or several candidate keys (:634-635).
4. The protected header must be byte-for-byte the encoding of {1: -8, 4: kid} (:631); any other protected bytes are rejected with ENVELOPE.
5. The signed message is encode(["Signature1", protected, b"", payload]) built by the decoder's own encoder (:637), with `payload` the received payload byte string unchanged; the payload is only decoded after the signature check (:638-640).
6. decode_item accepts an item only if re-encoding it gives the same bytes (:268-269); items outside the profile (major type 7, simple values or floats :172-176, indefinite lengths :178-181, tags other than 18 :194-195) set the `outside` flag (initialised :128), which is rejected as NON_CANONICAL (:262-263).
7. SHA-256 uses hashlib and comparisons use `!=` on bytes; no constant-time comparison is used.
8. A ToolError (tool could not be run) is not caught inside ed25519_verifies or verify_signed (:287-310, :618-645); the only `except ToolError` in refdecode.py is in main, which returns 1 (:994-996). No test of every call path was run.
9. Python's `re.fullmatch` and `str` semantics are what define identifier and text fields (:339-352, :358-364).
10. Paths: the decoder calls openssl by absolute path and removes PATH (env contains only OPENSSL_CONF) (:30, :301); the test asserts PATH is not searched (test_refdecode.py `test_path_is_not_searched`, :1416).
11. rulecheck: an import path in the Go source text is the only thing the rule looks at; a library not in the isCryptoImport list is not reported (lint.go:56-68). main.go:76-77 lists "an unlisted library, cgo, go:linkname" under `crypto:` in the list of things the rulecheck checks are known not to see (introduced at main.go:50-52). It is not the bullet for the judged check, which is main.go:78.

## 4. What the tests and fuzz tests cover, and what they do not

### test_refdecode.py (class names with line numbers)
- Cbor (:61-160): malformed, reserved additional info, non-canonical, depth, key order, encode refusals.
- CborFuzz (:197-225): 20000 random byte strings (seed 1, :206-209) and 3000 random items with truncations and byte mutations (seed 2, :211-226); checks only that an accepted input re-encodes to itself and a rejection has code MALFORMED or NON_CANONICAL.
- Diag (:244-295): diagnostic-notation reader incl. a random round trip (seed 3, :280-).
- Records (:351-625) and EveryRecord/EveryEntry (:1059-1356): field-by-field tables over every record, required/optional, wrong types, key-order of checks, role/purpose tables, small and ceiling boundaries.
- Signed (:648-849): envelope shapes, tag 18 only, trusted key and signature, payload steps, collection-receipt purpose, package, sealed, bundle P1 to P9.
- Openssl (:1358-1420): known answer both ways; wrong sizes never reach openssl (subprocess.run mocked, :1384-1391); fake openssl scripts giving any answer but the two plain ones raise ToolError (:1393-1403); missing program; an openssl that always answers alike fails the known answer; PATH not searched.
- Trust (:1422-1469): good, refused shapes, the seven small-order encodings with and without the sign bit (:1445-1462; the list is re-typed in the test, not imported); a demonstration that openssl accepts a no-private-key signature under the identity point (:1464-1470).
- Vectors (:1482-1815): golden vectors agree; command line; every error code and every stated field checked; every byte of a valid signed vector flipped (one bit, XOR 1) and every prefix cut, each must reject (:1577-1590, for authorization, manifest, collection-receipt, promotion, package, sealed); 300 random mutations per record type that must only reject with a known code (seed 4, :1592-1602); malformed vector files; file set fixed; openssl failing midway never agrees.
- Independence (:1816-1825): parses refdecode.py with ast and asserts its imports are standard library only.

### What they do not cover (facts about absence, from reading)
- No Ed25519 test with a non-canonical S (S >= L), non-canonical R or A, or small-order R under a valid key; no comparison of openssl against another verifier (docs/requests/T-222.md says so). The wrong-signature cases are those in the golden vectors, bit flips and truncation of the vector files (:1577-1590), and in test_trust_and_signature (:705-722) single-bit flips of the signature at bytes 0, 31, 32 and 63 (:711-715), a swapped payload (:716-717) and a stolen kid under another key (:720-721).
- No test of X25519 public keys beyond length, kid derivation and purpose/algorithm pairing; no age header, nonce or recipient parsing exists in the decoder.
- No multi-byte or multi-bit mutation across a signed record is asserted to reject (the mutation tests accept either outcome; only the single-bit flip test demands rejection).
- The fuzz tests are seeded loops in unittest, not coverage-guided; no Python fuzz target. AGENTS.md convention "every exported function that parses untrusted input has a fuzz test" is a Go convention; whether it applies to these Python tools is not stated in what was read.
- No test of timeout behaviour of the 60 s limit (:302) or of a key/message file left behind.
- No test for a signature check order issue (signature is verified before payload parse by design, :638-640); test_trust_and_signature (:705-722) has a comment "Nothing in the payload is looked at before the signature" and asserts BAD_SIGNATURE for payload b"\xff" with the original signature (:718-719).
- Fixed trust-list tests run only on keys made in the test run with openssl; the golden vectors' keys come from generate.py (a different program the decoder claims independence from; the author read it before writing, docs/requests/T-222.md "How independent it is").
- Tests are not judged by `make verify-red` (T-210 choice 3) and `scripts/gate.sh` does not run them (docs/requests/T-222.md last section); Makefile:372 runs them under `make verify`.

### tools/rulecheck tests
- lint_test.go and rules_test.go exercise the crypto rule: internal/crypto allowed (lint_test.go:88-89), testdata/_hidden/.dot directories skipped (:90-93), reported imports (:101, :142-151), acceptance exceptions and which age subpackages remain refused (:158-250), build-tagged files still read (:284-287), library list (rules_test.go:781-794).
- The only Go fuzz target in the package is FuzzJudged (judged_test.go:161), which is for the judged check, not for the import rule or for `cryptoImports`.
- Not covered by the rule or tests (by reading): a crypto library not in the list at lint.go:56-68; cgo or go:linkname use of crypto (acknowledged in main.go:76-77); non-Go files and Python (the Python decoder's use of hashlib and openssl is outside the rule, and rule 7's exception for it is an owner answer in docs/requests/T-222.md); files under vendor/ (the walk skips vendor/, lint.go:49-52; importedFindings only considers packages of the main module, `checked` lint.go:263-268, so vendored packages were not seen to be read by either).

## 5. Provisional and open decisions it rests on (docs/DECISIONS.md)

- **D-19** (Provisional): key provisioning and rotation; hybrid post-quantum age recipients are the chosen direction, "Nothing on main uses them yet: X25519 stays what the code does until ... a person's cryptographic review say otherwise". The decoder encodes algorithm names "ed25519" and "x25519" only (refdecode.py:420-422, :462-463). It would need to change if D-19's direction lands.
- **D-08** (Provisional): 64 MiB maximum transfer size; the parser ceiling equals it (docs/PROTOCOL.md "Parser ceiling and configured limit"; refdecode.py:32).
- **D-16** (Provisional): LOW-to-HIGH encryption; the recipients field accepts only ["HIGH"], ["LOW"] or ["HIGH","LOW"] (recipients :372-373, used at :540), and manifest_rules (:472-474) require the route to be among them and ["HIGH"] alone on a HIGH route, so on LOW the code accepts ["LOW"] or ["HIGH","LOW"]. docs/PROTOCOL.md says the schema "decides neither" D-16 outcome (:288-290).
- **D-15**, **D-02**: Decided; not relied on in this code beyond route names.
- **D-13** (Open) and **D-26** (Open): no real data policy; the decoder says it is for published test vectors only.
- **D-31**/**D-32** (Decided): D-32 says until the judged harness exists "a passing gate finds mistakes, not forgery, and a person reviews every change" (docs/DECISIONS.md D-32). Relevant to how much weight rule 7's lint carries.
- Not a D-number: docs/requests/T-222.md section 1 (owner answer 2026-12-01 accepting openssl and hashlib for this decoder as an exception to AGENTS.md rule 7) and section 2 ("PROVISIONAL: where PROTOCOL.md can be read two ways": non-integer/text map keys and the ENVELOPE versus TOO_LARGE order for an oversize non-signed value in a signed-record field; the decoder takes its own reading, generate.py takes the other; no golden vector holds either). Also its third point: two trusted entries for one kid, decoder rejects with UNTRUSTED_KEY while generate.py takes the first.
- AGENTS.md rule 7 itself ("No custom cryptography. Use the wrappers in internal/crypto") and its acceptance-test exception, which tools/rulecheck/lint.go:70-81 implements.

## 6. Questions for the reviewer

1. openssl `pkeyutl -verify -rawin` for Ed25519: does the pinned image's OpenSSL (3.0.22 per docs/requests/T-222.md) enforce S < L and reject non-canonical R/A? Does it differ from Go's crypto/ed25519 (used in internal/crypto) in any accept or reject case, and does it matter that a reference decoder might accept what the Go code rejects, or the reverse?
2. Is the small-order list (refdecode.py:65-75) complete for the purpose, and is refusing at trust-list load (:821) the right place? Should mixed-order or non-canonical public keys also be refused? (X25519 entries get no such check.)
3. kid is taken from the last 16 bytes of the protected bytes (:630) and then confirmed by exact equality with the re-encoded header (:631). Is that sufficient, and does anything depend on the kid being only 16 bytes of the SHA-256 (collision margin, :283-284)?
4. The signature check precedes payload field checks (:638 then :640). The payload bytes are still parsed after signature success only; is there anything parsed from untrusted bytes before that point other than the envelope (it is: the whole item via decode_item :259, which includes the payload as an opaque byte string)?
5. Signed bytes are ["Signature1", protected, h'', payload] (:637) with empty external_aad. Does this match the COSE_Sign1 Sig_structure the contract names, and is the context string/label correct?
6. Domain separation: the same Ed25519 key may serve two purposes (test_refdecode.py "test_one_public_key_may_serve_two_purposes", :1341) and verify_signed looks keys up by kid plus allowed purposes (:633). Is it intended that one key can be trusted for several purposes and record types, and that one fitting entry counts "whatever else the key is trusted for" (test :1152)?
7. verify_signed rejects when more than one trusted key fits (:634-635), while generate.py takes the first (docs/requests/T-222.md). Which behaviour should the Go code and the contract have?
8. subprocess use: openssl reads key, message and signature from files in a TemporaryDirectory (:292-297); any concern about temp-file races, 60 s timeout turning a hang into ToolError (:302-310), or the empty environment hiding needed configuration? Is the exact stdout match robust to localisation or version changes?
9. Is the Python decoder's exception to AGENTS.md rule 7 (T-222 answer of 2026-12-01) appropriately narrow? Test and decoder both shell out to openssl (test_refdecode.py:622-625).
10. Tests: are the single-bit flips plus 300 random mutations per type (:1577-1602) an adequate substitute for coverage-guided fuzzing here, and should a Python fuzz test exist for `decode`, `parse_diag`, and `load_trust`? What would the reviewer add for Ed25519 malleability vectors?
11. Rule 7 lint: is a fixed list of library paths (lint.go:56-68) acceptable, given unlisted libraries, cgo and go:linkname are known ways around it (main.go:76-77)? Is skipping vendor/testdata/dot and underscore directories (lint.go:49-52) acceptable given importedFindings re-checks packages `go list` reports (:205-237)?
12. The acceptance exception allows `filippo.io/age` but not subpackages (lint.go:77-81), citing plugin; does the reviewer agree age itself is acceptable to decrypt test packages, and note D-19's direction toward ML-KEM-768 hybrid recipients would change what test code needs?
13. Provisional readings in T-222 section 2: which reading of PROTOCOL.md should be the contract, so the decoder, generate.py and the Go code agree (non-integer map keys; ENVELOPE versus TOO_LARGE)?
