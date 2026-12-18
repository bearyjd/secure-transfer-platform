# Review dossier: internal/printer

**This is NOT a review.** It is a list of facts and questions to help a human cryptographic reviewer. It makes no claim that anything here is secure, correct or fit for real use. Source: origin/main at 9c57a4e. Paths are under `internal/printer/` unless stated. Synthetic data only.

## 1. What it does

- Package comment, `label.go:1-18`. It draws a PNG-able picture (`*image.Paletted`, 1 dot per pixel, 62 mm tape at 300 dpi, `label.go:37-54`) of a signed authorization. It drives no printer; the printer model is open (D-21).
- Single entry point `Render(envelope, issuers)` (`label.go:103`):
  1. Clones the envelope (`:105`).
  2. `authorization.VerifyRecord` (`:106`; `internal/authorization/verify.go:42`), which calls `wire.OpenSigned` (`internal/authorization/wire/signed.go:76`). This is verification order steps 1 to 14, with the caller's key set as trusted issuers.
  3. `qr.Encode(envelope)` (`:110`; `internal/authorization/qr/qr.go:50`): QR at error correction level M, max version 28.
  4. `symbol.ModuleDots(PrintableDots)` (`:114`), then layout and drawing (`:118-170`).
- On the label as text, from the verified record only: route (HIGH or LOW banner), "SYNTHETIC DATA ONLY", TransferID, "BY <issuer>", ISSUED and EXPIRES as UTC (`:124-129`, `:152-170`). The five Ws (provenance) are not printed as text (`:15-17`). They are in the QR, readable by anyone who scans it (D-13).
- Own bitmap font (`font.go`), so no host font is used. `Label.PNG()` adds a `pHYs` chunk by hand (`:249-277`).
- Caller in the repo: `cmd/control/label.go:69`.

## 2. Where it handles keys, nonces, signatures or untrusted input

**Key material on the label (the D-19 question).**
- The package has no recipient key, no private key, no nonce and no random source. `grep` finds no recipient, random or nonce code in `label.go` or `font.go`, and `label.go` imports nothing from `internal/crypto` (`label.go:20-35`). Verification is done by the packages it calls (see Signature handling).
- What the label does carry: the QR holds the whole signed envelope, `EncodeLabel(envelope)` (`qr.go:51`). Per `wire/signed.go:71-72`, that is a COSE_Sign1 with protected header `{1: -8, 4: kid}`, the payload and the signature. So the QR includes the signer's key id (a hash of the public key, per `docs/requests/D-19.md`) and the signature. The reviewer should confirm the wire definition in `docs/PROTOCOL.md`, since I did not read it in full.
- The record fields (`internal/authorization/authorization.go:76-88`) are TransferID, Issuer, IssuedAt, ExpiresAt, Route, Provenance and Operator. None is a recipient key or recipient key id.
- `Record.KeyID` (signer key id, `verify.go:32`) is held in `Label.record` (`label.go:133`) and returned by `Record()` (`:224`). It is not drawn as text.
- `docs/requests/D-19.md` (section "Request of 2026-12-14") asks whether the label should name the recipient key. It records that keys in the label are "not an option", that the agent recommends no change (option A), and that nothing is decided. In `label.go` as of 9c57a4e, no recipient identifier is drawn (see the record fields above).

**Signature handling.**
- Verification is delegated: `label.go:106` (`VerifyRecord`), `signed.go:85-95` (kid looked up in the trusted set, then `signer.Key.Verify`). `label.go` imports no `internal/crypto` function (`label.go:20-35`); the one hand-written checksum is the PNG CRC (`:275`).
- `Render` returns an empty `Label{}` on any error (`:107-169`). The route switch has a default refusal (`:149-151`).
- Time is not checked (`:12-13`, `:101-102`). An expired or not-yet-valid authorization still gets a label.

**Untrusted input.**
- `envelope []byte` (`:103`): size is bounded by `authorization.Limit` (1024, `authorization.go:39`), passed to `wire.OpenSigned` (`verify.go:43`) and used by `wire.Decode` (`signed.go:77`). `TestRenderRefuses` tries `Limit+1` bytes (`label_test.go:506`).
- Verified-but-attacker-influenceable strings drawn as text: `record.Issuer` (`:126`) and `TransferID` (`:125`). Issuer goes through `centre` (`:195-221`), which rejects empty text, text wider than `PrintableDots` (`:199`) and any rune without a glyph (`:205-208`). The width uses `len(text)`, which is bytes, with a comment that multi-byte runes have no glyph (`:196-198`).
- `stamp` (`:176-178`) converts uint64 seconds to int64 with a `//nolint:gosec` that relies on the contract's maximum time (end of year 9999, `wire.MaxTime`).
- `withResolution` (`:262-277`) edits PNG bytes made by `image/png`; it checks length and the IHDR tag (`:265`) and writes the CRC by hand (`:275`).
- Provenance (who, why, ...) is never drawn as text, so only the QR carries it.

## 3. Invariants the code relies on

1. The intended invariant: everything drawn comes from the verified `record`, or from `envelope` after verification (`label.go:106-170`). The comment says "what is verified is what is drawn" (`:104-105`). The clone is meant to stop the caller changing the bytes between verification and encoding; no race test shows this.
2. `qr.Encode` encodes exactly the verified envelope (`:110`). The test decodes it back (see section 4).
3. `VerifyRecord` enforces that Issuer equals the signer's appliance (`verify.go:51-53`), which is meant to make "BY x" match the key owner; the reviewer should confirm.
4. The signed Route is the one drawn (`:142-151`).
5. `wire.MaxTime` bounds the times, which is meant to keep `stamp` in range (`:177`) (`wire.Time` is applied to both fields at `authorization.go:136,140`).
6. The font has only the characters a label needs; any other rune is an error, never replaced (`:194`, `:207`).
7. Layout assumes `qr.PrintableDots = 696` and 300 dpi (`qr.go:30-34`); both unconfirmed (D-21).
8. Intended: `Label` is not changed after creation. `Image()` returns a copy (`:228-238`). The fields are unexported and `Record()` returns by value; `Authorization` holds only strings, arrays and integers (`authorization.go:76-88`). `TestLabelIsNotShared` clears one envelope copy and the image only, not the `Record()` fields. `SymbolArea()` and `ModuleDots()` return values.
9. The caller supplies `issuers` as the trusted authorization-signing keys (`:96-97`). The package does not check that the set is only that purpose. I did not check how `wire.KeySet` records purpose.

## 4. What tests and fuzz tests cover, and what they do not

Files: `label_test.go` (653 lines), `picture_test.go` (294 lines). I did not run them. Tests use development keys made from a seeded ChaCha8 (`label_test.go:42-57`), so no real secrets.

Covered (by test name):
- `TestLabelSymbolDecodesToTheSignedAuthorization` (`:198`): the QR, scanned with the gozxing decoder, gives back the signed bytes at level M, and `VerifyRecord` matches the label's record.
- `TestLabelSymbolGeometry` (`:223`), `TestLabelLength` (`:438`), `TestPNGStatesThePhysicalWidth` (`:265`), `TestResolutionNeedsAPNG` (`:528`).
- `TestLabelText` (`:355`): the six lines of text read back, nothing drawn outside the allowed areas. `TestRouteBanner` (`:415`). `TestLabelPicture` and `TestFontHasOnlyTheSheetsCharacters` (`picture_test.go:194,285`), `TestFont` (`:539`).
- `TestSameRecordSameFile` (`:452`): deterministic output. `TestLabelIsNotShared` (`:466`): no aliasing of input or output.
- `TestRenderRefuses` (`:489`): refuses empty, truncated, extra byte, oversized, changed payload, changed signature, no trusted key, another key, the key of another appliance (IssuerMismatch), and a non-record. It checks the refusal code and that no label comes with the error.
- `FuzzRender` (`:595`): random bytes against a trusted set. If a label is made, `VerifyRecord` must pass and the QR must decode to the same bytes.
- `FuzzRenderFields` (`:622`): records with arbitrary issuer, who, why, times and route: any that `authorization.Sign` accepts (others return early, `:635-637`) must render, have 6 lines of text, and the symbol must decode to the envelope. This is the fuzz test's stated check; I did not run it. The 6-line count (`:644`) is the only check in it on whether five-W text is drawn.

Not covered, as far as I can see (reviewer to confirm):
- No test that the label has no key material beyond what the envelope holds, or that no recipient key id appears (D-19). The six-line count (`:644`) and blank-picture check (`:405-411`) cover the text only. The QR content is the full envelope by design.
- No test of expired or not-yet-valid authorizations being drawn (the code deliberately does not look at time).
- Fuzzing the PNG helper `withResolution` directly: it is reached only with `image/png` output. `TestPNGStatesThePhysicalWidth` is the check.
- No scan test on real print hardware or a physical scanner (D-21 open). The decoder in tests is a software one.
- The QR encoder (`qr.go` imports `github.com/makiuchi-d/gozxing/qrcode/encoder`) and the test decoder (`label_test.go:18-19`, `scan` at `:179`) are from the same library, gozxing. A round trip through one library family does not show that another reader decodes the symbol. The test decoder is also told the area holds only a symbol (`PURE_BARCODE`).
- Time-of-check: only the clone defends against a changing slice; no race test.
- `FuzzRender` has one trusted key only; it does not exercise a multi-key set. Its seeds include one valid envelope; whether the fuzzer reaches other valid ones is not shown.

## 5. Decisions it rests on (`docs/DECISIONS.md`)

- **D-13** (Open): HIGH and LOW handling policies, "how sensitive provenance appears on the printed label". Contract version 1 defines only the plaintext label for synthetic data; the QR shows the five Ws to anyone who scans it (`label.go:15-17`).
- **D-19** (Provisional): key provisioning and rotation. Hybrid post-quantum age recipients are the direction; nothing on main uses them. The signature scheme is left open (receipts use Ed25519 today, per `docs/requests/D-19.md`). The label request of 2026-12-14 is recorded there, undecided; as of 9c57a4e, the latest commit on origin/main was the request itself. origin/main has since moved (ea7ede5); `git diff 9c57a4e origin/main` is empty for the files cited in this dossier except `docs/requests/D-19.md`, where main adds an option paper from line 109.
- **D-21** (Open): exact Brother printer model. The package says nothing shows that a label prints or scans (`:4-5`).
- **D-26** (Open): retention and deletion; relevant to how long a printed label with provenance may exist. Not named in the code.
- Layout provisional per `docs/requests/T-060.md` (`label.go:7-8`). The commit that added the package is 0e02822 (T-060, "provisional", #53).
- I did not check D-22/D-23. They concern the display and power, not the label.

## 6. Questions for the reviewer

1. Is the signed envelope, including the signer key id and the signature, acceptable to show to every person who scans the label? Does D-13 say who may scan?
2. Should a recipient key identifier ever be on the label? D-19's request lists options A, B and C and says nothing is decided. Does the current code match what the reviewer wants to review under option A?
3. `Render` accepts any envelope that verifies under the supplied key set. The caller passes `config.issuers` (`cmd/control/label.go:69`), which `cmd/control/config.go:19-21,81` describes as this appliance's own authorization-signing keys, built with `wire.NewKeySet`. Does the set contain only those, and is the purpose enforced in `wire.KeySet` or only by the caller?
4. `Render` ignores the time window (`:12-13`), but its caller `cmd/control/label.go` calls `authorization.CheckWindow` after `Render` (`:80`) and refuses an authorization outside its window. Is it acceptable that the package alone would label an expired one, given that the caller is the only guard? SOURCE's checks use an `authorization.Verifier` (`cmd/source/checks.go:39,64`), whose verify path calls `CheckWindow` (`internal/authorization/verify.go:158`); I did not trace SOURCE's whole path.
5. The signature algorithm (COSE with `alg -8`, i.e. EdDSA) is verified in `internal/authorization/wire`, not here. Is the review of that package in scope, and who owns it?
6. Is there any side channel in rendering (timing, output differences) that matters for a signed public record? The code handles no secrets, so this may not apply; the reviewer should say.
7. `centre` measures width in bytes (`:198`). With only one-byte glyphs this is consistent. `TestFont` checks that `centre` refuses "é" and a 39-character line (`label_test.go:584`). Through `Render`, an issuer must match `^[a-z][a-z0-9-]{0,31}$` (`wire/record.go:126,131`, applied at `authorization.go:131-132`), so a multibyte issuer cannot reach `centre`. The "é" in `FuzzRenderFields` (`:624`) is in the `who` field, which is not drawn. Does the reviewer want a test through `Render` of the issuer rule, or is this enough?
8. The PNG `pHYs` chunk is built by hand (`:268-276`). Is a hand-built CRC acceptable under AGENTS.md rule 7 (no custom cryptography)? It is a CRC32 and not cryptographic, but the reviewer should decide.
9. Hybrid recipients (D-19) are far longer than 32 bytes. The request says the label is not affected; confirm that no future change would put them in the record (size limit 1024 bytes, QR version cap 28).
