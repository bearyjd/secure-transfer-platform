# Review dossier: internal/provenance

**This is NOT a review.** It is a map of facts to help a human cryptographic reviewer. It makes no claim that the package is secure or correct. Source: origin/main at 9c57a4e (the cited files under internal, cmd, tests/fixtures/vectors and the docs listed here are byte-identical at origin/main ea7ede5, so the line numbers hold at both). The package's own tests were not run (no Go toolchain on this host); test descriptions below come from reading the files.

## 1. What it does

- Defines record 2 of docs/PROTOCOL.md (the "five Ws": who, what, when, where, why): `internal/provenance/provenance.go:1-11`, `:36-43`.
- The package does no signing and holds no keys. The record is not signed by itself. It is embedded in a transfer authorization and covered by that record's signature (`provenance.go:2-6`; docs/PROTOCOL.md:252-255, which says "Vectors also give it on its own").
- API: `Value()` (`:47`), `Marshal()` (`:64`), `Parse(data)` (`:78`), `FromValue(item)` (`:89`). Encoding, decoding and field checks are delegated to `internal/authorization/wire`.
- Callers outside `_test.go` files: `internal/authorization/authorization.go` (field at `:85`, `Value()` at `:93`, `FromValue` at `:149`) and `internal/authorization/create.go:12,49` (import and a request field). Also `cmd/control/provenance.go` and `cmd/transferctl/create.go`, which build a `provenance.Provenance` value (cmd/control from a JSON file with its own parser, `parseProvenance`, before the package's checks); this dossier did not follow what they do next. Test or helper importers (also cmd/source/bench_test.go, internal/authorization/authorization_test.go, cmd/control/provenance_test.go; cmd/control/issue.go:82 calls `parseProvenance`): printer, manifest, `retrievaltest`, `authztest`, end-to-end demo, deploy/podman/demotool tests.
- The five Ws are not encrypted (`provenance.go:7-9`). The contract's label carries them in clear in the scanned symbol, for synthetic data only (docs/PROTOCOL.md:220-231); internal/printer/label_test.go:642-646 asserts that no text line of the label shows a W.

## 2. Where it handles keys, nonces, signatures or untrusted input

- Keys, nonces, signatures: none in this package. The word "keys" in the code means CBOR map keys (`provenance.go:26-33`: who=2, what=3, when=4, where=5, why=6). Signature verification of the surrounding record is elsewhere, in `internal/authorization`, which is outside this dossier.
- Untrusted input, entry points:
  - `Parse` (`provenance.go:78-84`): raw bytes. Calls `wire.Decode(data, Limit)`, with `Limit = 1024` (`:23`).
  - `FromValue` (`:89-105`): an already-decoded item, called by authorization.go:149 on a value taken from the decoded outer record. This function trusts the caller's decode and size limit (see section 3).
  - Field checks: `wire.CheckRecord` (internal/authorization/wire/record.go:72-88), `CheckFields` (`:37-60`), `wire.Time` (`:100`, 0 to MaxTime = 253402300799), `wire.Text` with `ValidText128` (`:111-118`, `:136-148`). The text rule is 1 to 128 bytes, valid UTF-8, no U+0000..U+001F or U+007F..U+009F.
  - Canonical-encoding enforcement, in `wire.Decode` (internal/authorization/wire/cbor.go:64-91, re-encode check at :81-89): length limit, then malformed (including trailing bytes), then non-canonical, and finally re-encode and compare with the input.
- Emitting: `Value()` runs `FromValue` on the map it just built (`provenance.go:57`), so `Value()` refuses invalid content before encoding. `wire` is shared by the encoder and the parser (see question 6). `Marshal` then calls `wire.Encode` (`:69`).
- Error content: the package comment says errors name the field and not its content (`:10`). The code that builds errors is in wire: `Refusef` (defined elsewhere in wire; not read here), `annotate` (record.go:62-70). CheckFields' unknown-key error names no key, and its missing-key and annotate errors name key numbers (`:49`, `:69`). Whether every wire error path omits content was not checked beyond these.

## 3. Invariants the code relies on

- `FromValue` does not check size. The 1024 limit applies only in `Parse`; on the embedded path the limit must come from the outer record's decode. The limit table is docs/PROTOCOL.md:192-207, where record 2 is 1024 and record 1 (whole envelope) is also 1024. `authorization.Limit = 1024` is declared at `internal/authorization/authorization.go:38-39`; this dossier did not trace where it is applied.
- `Decode` compares a re-encoding with the input (cbor.go:81-89), and `FuzzParse` (provenance_test.go:185-204) asserts that an accepted input re-encodes to the same bytes through `Marshal`. This is a test assertion, not a proof.
- `CheckFields` (record.go:37-60) documents that `fields` are in ascending key order (`:38-39`); it does not check this, and does not check that field keys are unique. `FromValue` passes keys 2..6 in order, and `CheckRecord` prepends 0 and 1.
- `CheckRecord` requires `record_type == 2` and `schema_version == wire.SchemaVersion (1)` (record.go:72-88, :11-12). These two are checked, and refused with WrongRecord or UnsupportedVersion, before the unknown-key check (read from the code; the tests were not run).
- Unknown keys are refused, including non-integer keys (record.go:41-46). Missing keys are refused (`:47-51`). Within `CheckFields` the whole map is checked for unknown and missing keys before any value, and values are checked in the order of `fields`.
- A refused parse returns the zero `Provenance{}` (`:90-104`; read, not run; asserted for the invalid vectors in TestVectors, provenance_test.go:74-76, and for refusals in `FuzzParse`, `:194`).
- Text is kept byte for byte, with no normalisation (`provenance.go:37-38`). No Unicode normalisation or confusable handling is done, so two visually identical strings can differ.
- `When` is the time of collection as a claim by the author (`provenance.go:40`). Nothing in this package compares it with a clock or with an expiry; the outer record was not checked for that.
- Contract version 1: schema version 1 only; version 2 is refused with UnsupportedVersion in `CheckRecord` (record.go:72-88; read, not run).

## 4. What tests and fuzz tests cover (internal/provenance/provenance_test.go, 227 lines)

Covered:
- `TestVectors` (`:53`): reads tests/fixtures/vectors/provenance.json. The valid ones (basic, unicode, epoch-when, max-when) must parse and re-encode byte for byte. The invalid ones (15: keys-out-of-order, non-shortest-integer, trailing-bytes, truncated, unsupported-version, unknown-field, wrong-record-type, empty-text, control-character, when-too-late, negative-when, missing-why, invalid-utf8, text-key, duplicate-key) must give the named error code and return a zero value.
- `TestEveryField` (`:80`): wrong record type, version 2, an unknown field, each missing field, bad text in each of the four text keys (empty, 129 bytes, newline, U+0085, bytes, integer), bad time (over max, negative, text).
- `TestRefusalsOfOurOwnRecord` (`:123`): `Value`/`Marshal` refuse an invalid record with BadValue.
- `TestErrorsCarryNoContent` (`:147`): a marker string does not appear in the errors for bad text, a text key or an unknown key.
- `TestLongestRecordFitsTheLimit` (`:168`): a maximal record fits in 1024 bytes; 1025 bytes give TooLarge.
- `FuzzParse` (`:186`): accepted input re-encodes to exactly the input; a refusal carries a code and returns the zero value. `FuzzFromValue` (`:208`): decodes with `wire.Decode(data, 4096)`; an accepted item must re-encode to exactly the input. It does not check anything about refusals (it returns on error).

Not covered by this package's tests (facts, not judgment):
- Signature coverage of the provenance and its binding to the authorization (tested, if at all, in internal/authorization).
- Tampering with a field after signing, and promotion dropping or forging provenance (THREAT-MODEL TM-23, docs/THREAT-MODEL.md:90, points to AT-19). This dossier did not check what AT-19 does.
- `FuzzFromValue` seeds are the same vectors (valid and invalid) as `FuzzParse`. The fuzzers do not build deep or odd `wire.Map` values directly; they go through `wire.Decode` first. Whether a decoded item can have a shape that Decode never produces but a caller could pass (for example a non-`uint64` key type) is covered only by hand-written cases ("text-key", `TestErrorsCarryNoContent`).
- label_test.go:642-646 (FuzzRenderFields) asserts that the label has 6 text lines (route, marking, id, issuer, two times) and no line for any W; the Ws are only in the scanned symbol, which the test decodes back to the envelope (:648-650). Samples with long and non-ASCII provenance are at label_test.go:104-134. No test uses control or bidirectional-format characters in text beyond C0 and C1 (for example U+202E, U+200B). `ValidText128` (record.go:138-148) does not exclude them.
- Fuzz runs are bounded by whatever CI gives; no corpus size or run time is recorded in this package.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- **D-13 (Open)**, DECISIONS.md:27: how sensitive provenance appears on the label. Contract version 1 defines only the plaintext label for synthetic data (also PROTOCOL.md:220-231 and :610-614; docs/requests/T-002.md section 1 lists unchosen options). Package comment `provenance.go:7-9`.
- **D-16 (Provisional)**, DECISIONS.md:30 and **D-17 (Provisional)**, :31: promotion, which TM-23 cites for provenance checks.
- **D-08 (Provisional)**, DECISIONS.md:22: the parser ceiling, relevant to the size limits.
- D-39 (Provisional), DECISIONS.md:48: the judged tests are to fail on a run that prints "a provenance text made at random". Nothing on main judges this yet, per that row.
- D-ids that govern the outer signature (not read for this dossier): see docs/DECISIONS.md.

## 6. Questions for the reviewer

1. `FromValue` has no size check. Is the embedded path's bound (outer record limit) tight enough that a 1024 limit for record 2 is never exceeded there? Which function enforces it?
2. Does the outer authorization signature cover the exact bytes of the embedded record, with canonical re-encoding, so that `FromValue` accepting a value cannot hide a second representation?
3. `ValidText128` allows U+202E and other format or zero-width characters, and any non-normalised Unicode. Is that acceptable where the text is scanned from the printed label and shown to a person or an operator?
4. The text stays in clear in the label's symbol (D-13 open). Is it clear to the reviewer and to users that the contract allows this for synthetic data only, and what stops a real-data authorization from using this label path?
5. `When` is only range-checked (0 to 9999-12-31). Should anything relate it to `issued_at` or `expires_at` in the outer record?
6. `Value()` validates its own output through `FromValue`; is it fine that the encoder, the parser and the test vectors share one implementation (wire) and so share any bug in it? Are the vectors in tests/fixtures/vectors/provenance.json independent of the Go code?
7. Do the refusal error strings in `wire` (`Refusef` with `%d bytes, limit %d`, key numbers) leak anything that is not meant to be seen in logs?
8. TM-23 says provenance is checked by HIGH-DROP. Where is that check, and does it use this package?
