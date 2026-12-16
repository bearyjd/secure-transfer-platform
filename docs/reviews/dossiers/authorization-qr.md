# Review dossier: internal/authorization/qr

**THIS IS NOT A REVIEW.** It is a list of facts, with file:line, to help a
human cryptographic reviewer. It makes no claim that anything here is secure,
correct or fit for real data. Source: origin/main at 9c57a4e. Paths are
relative to the repository root.

## 1. What the package does

- `qr.go:1-13`: makes the QR symbol of a transfer authorization label, using
  the encoder of `github.com/makiuchi-d/gozxing` v0.1.1 (`go.mod:7`) with fixed,
  provisional parameters.
- `Encode(envelope []byte) (Symbol, error)` (`qr.go:50-82`): calls
  `authorization.EncodeLabel` (`qr.go:51`), encodes the text at error
  correction level M (`qr.go:55`), refuses version > `MaxVersion` 28
  (`qr.go:59-62`), checks the matrix is square and 17+4*version wide
  (`qr.go:65-68`), copies it to a `[]bool` (`qr.go:69-80`).
- `Symbol` accessors `Version`, `Size`, `Dark` (`qr.go:85-94`); `ModuleDots`
  (`qr.go:99-109`) returns the largest whole module size fitting a width, error
  if under 5 dots or empty symbol.
- The package does not sign, verify, decrypt or decode. It only encodes. The
  label text is `internal/authorization/label.go`: `"STP1"` + RFC 4648 base32,
  upper case, no padding (`label.go:15-21,31-36`). Decoding is
  `DecodeLabel` (`label.go:46-64`), in the parent package, not here.
- Importers outside tests: `internal/printer/label.go:33`.

## 2. Where it handles keys, nonces, signatures, untrusted input

| Item | Where | Fact |
| --- | --- | --- |
| Keys | none in package | No key, key id or secret is read, held or generated in `qr.go`. Tests make development keys (`qr_test.go:122-` via `authztest.Key`). |
| Nonces / randomness | none in package | No randomness in `qr.go`. Tests use `authztest.Random` with fixed seeds (`qr_test.go:122`, TestSizesFit). `authorization.New` takes injected random (`qr_test.go` TestSignedAuthorizationRoundTrip). |
| Signature | not touched here | The `envelope` argument (`qr.go:50`) is a signed envelope but `Encode` does not look at it: `EncodeLabel` "does not look at what they say" (`label.go:28-30`). Signature checking is `authorization.VerifyRecord` -> `wire.OpenSigned` (`verify.go:42-43`); the round-trip test calls it (`qr_test.go`, TestSignedAuthorizationRoundTrip). |
| Key material that may be carried | `qr.go:50` | Whatever bytes the caller passes are put into the symbol, 1 to 1024 bytes (`label.go:32`). The package cannot tell a signed authorization from other bytes: `TestEncodeRefusals`/`FuzzEncode` encode arbitrary bytes (`qr_test.go:348-362`). The signed record contains the signer's key id (`verify.go:59`, `KeyID: signed.KeyID`) and the provenance in clear (PROTOCOL.md section 1, lines 214-231). |
| Untrusted input | `qr.go:50` `envelope` | Only input of `Encode`; length bound 1..1024 enforced by `label.go:32`, before the encoder. |
| Untrusted input, third-party | `qr.go:55` | Text is passed to gozxing `Encoder_encodeWithoutHint`; the package trusts its result only after the version, shape and module checks (`qr.go:59-79`). |
| Untrusted input, decode side | not in package | Scanned text enters through `authorization.DecodeLabel` (`label.go:46`): length cap (`:47`), prefix (`:50`), base32 (`:54`), exact re-encode comparison (`:60`). Used in tests as `read` -> `DecodeLabel` (`qr_test.go:58-72,74-109`). |
| Display of data | `qr.go:11-12` | The symbol shows everything in the authorization to anyone who scans it (D-13, open). |

## 3. Invariants the code relies on

- `authorization.Limit` is 1024 (`authorization.go:39`); `MaxVersion` 28 is
  chosen to hold exactly that at level M (`qr.go:28-30`; checked by
  `qr_test.go` TestSizesFit, "exactly the largest version").
- The encoder returns a square matrix of 17+4*version modules whose cells are 0
  or 1; otherwise `Encode` errors (`qr.go:65-68,76-78`).
- Error correction is never lowered to fit (`qr.go:46-49`); level M only.
- Version depended on the length of the label text only in the one comparison
  the test makes: random bytes against zero bytes at 13 sizes (TestSizesFit).
- The quiet zone is not part of a `Symbol`; the printer must add 4 modules
  (`qr.go:25-27`).
- `ModuleDots` assumes `dots / (size + 8)` integer division (`qr.go:103`).
- Zero `Symbol` is empty; `Dark` returns false outside it (`qr.go:92-94`);
  `Dark` on a zero symbol short-circuits on `x < s.size` so it does not index.
- Constants 300 dpi, 696 dots, 5-dot module are assumptions, not measurements
  (`qr.go:5-9,31-37`).
- Failure returns the zero `Symbol` (`qr.go:53,57,61,66,77,101`).
- Caller owns `envelope`; `Encode` does not retain or zero it. No secret
  zeroing exists in the package (there are no secrets handled as such).

## 4. What tests and fuzz tests cover, and do not

File: `internal/authorization/qr/qr_test.go` (362 lines).

Covered:
- `TestSignedAuthorizationRoundTrip` (`:122`): four signed authorizations
  (new, short, longest, non-ASCII) -> symbol -> pictured -> read by gozxing
  decoder -> `DecodeLabel` -> `Verifier.Verify`, record equal. Level "M"
  asserted (`:74-109`, `roundTrip`). Test-mode clock is used.
- `TestGoldenVectorsRoundTrip` (`:164`): valid vectors from
  `tests/fixtures/vectors/authorization.json`, at least 3.
- `TestLabelLimits` (`:194`): constants compared with literals stated in the
  test; edges of `ModuleDots` for version 1 and 28.
- `TestSizesFit` (`:241`): 13 sizes up to 1024, version monotone, 28 at limit.
- `TestDamage` (`:270`): a blot of 2/9 of the side is read correctly; a blot of
  7/10 of the side is an error, not other bytes.
- `TestEncodeRefusals` (`:302`): 0, 1025, 65536 bytes refused with zero symbol.
- `TestSymbol` (`:312`): finder pattern, `Dark` outside, `ModuleDots` with
  0 and negative width, zero value.
- `FuzzEncode` (`:348`): any envelope 1..1024 round-trips at level M; other
  lengths error. Seeds: nil, {0}, 1024x0xff, 1025 zeros.
- Label text fuzzing is in the parent package: `FuzzDecodeLabel`,
  `FuzzEncodeLabel` (`internal/authorization/label_test.go:106,127`).

Not covered (stated by the tests or visible from them):
- Scanning a real printed label with a real scanner or camera. `read` uses
  `PURE_BARCODE` on an upright, noiseless picture (`qr_test.go:49-57` region
  comment); that 1024 bytes scan reliably is explicitly not shown
  (`qr.go:8-9`; PROTOCOL.md lines 215-218 give it to T-020 to prove and T-901 to check).
- Any printer: model is open (D-21); dpi and width are assumed.
- Rotation, perspective, blur, glare, low contrast, partial symbols;
  damage test is one square blot only.
- Fuzz of the gozxing encoder against hostile text: input is always base32
  text of bounded length, so only that alphabet is exercised.
- Determinism or byte-for-byte stability of the symbol across gozxing
  versions: no golden image/matrix is compared; only round trip.
- Mask choice or any side channel of the encoder; not tested.
- Concurrency: tests run `t.Parallel()`; no shared state test beyond that.
- `Encode` error branches `qr.go:57,61,66-68,77` are not exercised by the
  tests: there is no test double for the encoder, and line 61 cannot be
  reached while `authorization.Limit` is 1024 (TestSizesFit shows version 28 at
  the limit).
- The decoder in the tests is gozxing, same library family as the encoder, not
  an independent implementation.
- Behaviour with the `-race`/long-run or memory use: not examined.

## 5. Decisions the package rests on (docs/DECISIONS.md)

- **D-13 (Open)** exact HIGH/LOW handling policies, includes how sensitive
  provenance appears on the label. Contract v1 defines only the plaintext label
  for synthetic data (`qr.go:11-12`; PROTOCOL.md 220-231; `authorization.go:21`).
- **D-21 (Open)** printer model: the dpi, printable width and minimum module
  are assumptions (`qr.go:6-8`).
- **D-19 (Provisional)** key provisioning and rotation: the signature on the
  envelope comes from keys outside this package; D-19 says X25519 is what code
  does today, hybrid post-quantum is a chosen direction not yet in code. A
  request on naming the recipient key in the label is `docs/requests/D-19.md`
  on origin/main (commit 9c57a4e, the source commit of this dossier; the same
  change was earlier made on branch `request/D-19-key-id-in-label` as 6085702).
  This dossier did not assess whether it affects this package.
- Provisional choices not numbered in DECISIONS.md, recorded in
  `docs/requests/T-020.md`: item 1 label form C (`STP1` + base32, alphanumeric
  mode); item 2 level M, version <= 28, module >= 5 dots, quiet zone 4; item 3
  scanning reliability not proven.
- D-02/D-15 and the other isolation decisions: not relied on by this package.

## 6. Questions for the reviewer

1. The label carries the whole signed envelope, including provenance in
   clear (PROTOCOL.md 220-231). Is that acceptable for synthetic data only, and
   what stops a label of non-synthetic data being printed (nothing in
   `Encode` checks; `label.go:29-30`)?
2. `Encode` accepts any 1..1024 bytes. Should it instead require that the bytes
   parse as a signed authorization, or is that rightly the caller's job?
3. The envelope is not secret but is bearer-like: does anyone who scans or
   photographs a label gain authority, and what binds it (expiry, route,
   drop, single use) outside this package?
4. Does the key id inside the envelope reveal anything the label should not?
5. Is trusting `gozxing` v0.1.1 (a third-party port; is it maintained, audited,
   pinned by hash in go.sum) acceptable? Are its decode side and encode side
   independent enough that the round-trip tests mean anything?
6. Is level M right for a printed, handled label, given `TestDamage` shows only
   a single blot and request T-020 lists Q at version 28-33?
7. The `DecodeLabel` canonical-form check (`label.go:58-62`) is the only
   barrier against alternative encodings of the same bytes; does the reviewer
   want the same exactness at the QR layer (e.g. mode, ECI, structured append)?
8. Is a deterministic encoder output required, and if so should a golden
   matrix test exist?
9. Is the printer-side use (`internal/printer/label.go:33`) in scope of the
   same review, since `ModuleDots` and `Dark` feed what is actually printed?
