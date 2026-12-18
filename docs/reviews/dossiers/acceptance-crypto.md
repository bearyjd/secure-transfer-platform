# Review dossier: tests/acceptance (cryptographic surface)

**THIS IS NOT A REVIEW.** It is a map for a human cryptographic reviewer. It
states what the code does and where, and it makes no claim that anything is
correct or secure. Where it says "no test" it means none was found by reading
and grepping; it may have missed one. The tests were NOT run for this dossier:
`go` is not on the PATH of the agent that wrote it.

- Base: origin/main at 9c57a4e ("D-19: request on naming the recipient key in the label").
- Paths below are relative to `tests/acceptance/`; `file:line` are at that commit.
- Rule 7 of AGENTS.md: under this tree the code uses the standard library's
  `crypto/*` and `filippo.io/age` (go.mod:6, v1.4.0), not `internal/crypto`.
  This code is test and judging code under `tests/acceptance/`; whether anything
  outside that tree imports it was not checked. D-32 says a passing gate finds mistakes, not forgery.

## 1. What it does

The tree is the acceptance suite (AT-01..AT-33, `at*_test.go`) plus the
helper packages it judges with. Those named in the request:

| Package | Role |
| --- | --- |
| `agehead` | Reads an age v1 binary header with no key: counts X25519 stanzas, checks line shape, says payload length (`agehead/agehead.go:86`). Decrypts nothing, checks no MAC (doc comment, `agehead.go:1-9`). |
| `ageopen` | Makes X25519 recipient key pairs with `crypto/ecdh` and hands them to `filippo.io/age`, opens a ciphertext with one key, and seals to given public keys (`ageopen/ageopen.go:35,74,97`). Its package comment says "What is here is cryptographic and needs a person" (`:7`). |
| `records` | Test-side writers: Ed25519 signing keys, X25519 recipient keys, COSE_Sign1 signing, KID, deterministic ids and content (`records/records.go:59-183`; the seed export is `records/transfer.go:29`). |
| `contract` | Test-side verifier of the signed records and bundles, written apart from the code under test (package comment, `contract/cbor.go:1-11`): signature, KID, trust purpose, digests (`contract/records.go:244-299,417-439,489-`). |
| `netkit` | Makes a test CA and server/client certificates (ECDSA P-256), and a TLS 1.3 server and client with pinning (`netkit/certs.go`, `server.go:94-111`, `client.go:97-125`). |
| `cdssim` | Builds and runs the real clapet-sim; uses SHA-256 only to name a temp dir (`cdssim/cdssim.go:164`). |
| `leak` | Scans files for registered secrets in clear, by 16-byte samples (`leak/leak.go`). Not cryptography. |
| `judge` | The harness that drives built programs and reads their results; `judge/tree.go:139` hashes a tree with SHA-256. |
| `fake/authz` | A fake authorization checker: its own CBOR/COSE verifier (it does not import package `contract`) with named injectable faults (`fake/authz/verify.go`). |
| `fake/opener` | A fake of the opener: parses an age identity and decrypts with `filippo.io/age` (`fake/opener/main.go:99-111,341`). |
| `fake/receiver` | A fake receiver with an mTLS server (`fake/receiver/main.go:153-195`). |
| `fake/source` | A fake SOURCE: builds packages and encrypts with `ageopen.Seal` (`fake/source/main.go:633-640`). |
| `fake/kit` | Shared by the fakes: client TLS with pinning, key-pair loading, `SmallOrder` (`fake/kit/client.go:75-135`, `kit.go:124-145`, `output.go:98`). |

The fakes exist so the judge can be self-tested: each has named faults
(`faulty("...")`) that a self-test must see the judge catch. Some of the
"wrong" crypto below sits behind a fault name; which does, and whether each
such fault is contained, was not traced and is for the reviewer.

## 2. Where keys, nonces, signatures and untrusted input are handled

### 2.1 Key generation and use
- Ed25519 signing key from `crypto/rand`: `records/records.go:82-89`. From a
  seed: `:94-97`. Its doc says it serves to check the package against the
  published golden vectors and that such a key is never configured into a program.
  It is also called by the fake programs, which read a 32-byte seed file and
  build the signing key from it (`fake/kit/kit.go:148-154`, `fake/source/main.go:229,1158`;
  at `:1156` a retry with no kept seed uses `random(32)`). The tests write
  the seed of a key they made with `records.SigningKey.Seed` (`records/transfer.go:29`)
  to such a file.
- X25519 recipient key, private half dropped: `records/records.go:108-115`.
- X25519 recipient pair for opening: `ageopen/ageopen.go:35-46`. The private
  key is turned into age's text form by the local Bech32 encoder
  (`ageopen.go:50`, encoder `:123-167`) and parsed with
  `age.ParseX25519Identity`. A check that the derived recipient string equals
  the stdlib-derived one is at `:54-58`.
- Private key written to the program under test as text: `ageopen.go:65-70`.
- Key id: first 16 bytes of SHA-256 over the raw public key: `records/records.go:66-71`;
  re-derived in `fake/authz/verify.go:445-447`.
- TLS keys: ECDSA P-256 from `crypto/rand`, `netkit/certs.go:84-91`; PKCS8 private
  key marshalled at `:152`.
- Random ids: `fake/control/main.go:181` (transfer id from `crypto/rand`,
  then its first 6 bytes are overwritten with `time.Now()` in milliseconds and
  the version/variant bits are set by hand, `:184-188`); `fake/source/main.go:515-521`
  (`random`); `:535` (fresh X25519 key for the `other-keys` fault).

### 2.2 Nonces and IVs
- No nonce is chosen in this tree. The age payload nonce is made by
  `filippo.io/age`. `agehead` only knows its length: `nonce = 16`
  (`agehead/agehead.go:32`), used in `PayloadLength` (`:47-53`).
  `agehead` does not read or check the nonce bytes.
- Certificate serial: 120-bit random, plus one: `netkit/certs.go:97-102`.
- The deterministic `NewTransferID` (`records/records.go:156-165`) and
  `Content` (`:175-183`, math/rand ChaCha8 seeded from SHA-256 of a text) are
  not secrets; the comment at `:176` says so.

### 2.3 Signatures
- Signing: `ed25519.Sign` at `records/records.go:103`; the signed structure is
  COSE `Signature1` with empty external AAD (`:121-123`); protected header is
  `{1: -8, 4: kid}` (`:118`).
- Verification, `contract` (the judge's reference): `contract/records.go:244-280`.
  Order: size limit 1024 (`:16,245`), tag 18, four items, empty unprotected
  map, signature length 64 (`:260`), KID lookup in the trust list filtered by
  purpose (`:263-274`), key length 32, `ed25519.Verify` (`:275-276`), then the
  payload decode. The protected header, read before the lookup, must be exactly
  `{1:-8, 4:kid(16)}` (`:263`, `:282-299`).
- Verification, `fake/authz` (a second implementation, which does not import `contract`):
  `fake/authz/verify.go:241-` ; protected header `:354-373`; `signatureHolds`
  `:378-396` builds the `Signature1` bytes by hand with `byteString` (`:398-409`)
  and calls `ed25519.Verify` (`:391`). Candidates are the trusted entries whose KID
  equals the record's (`:275-280`; every trusted entry under fault `any-trusted-key`);
  they are tried in turn (`:293-299`).
- Signature malleability: the fake can be told to reduce S modulo the group
  order (`fault malleable-signature`, `verify.go:383-390`, order constant `:376`).
  Without a fault, no code in this tree was found that checks S other than the
  call to `ed25519.Verify` (what it does is not read here).
- Small-order public keys: three lists. `fake/authz/verify.go:506-518` names 7
  encodings (with the sign bit masked). `fake/kit/output.go:98-108` flags only
  the encoding `01 00..00`, and `fake/source/main.go:181-185` does the same by
  `bytes.Equal` (both comments: the one point of small order the tests configure).
  See question Q6.
- Key and trust entry consistency: algorithm matches purpose, and KID equals
  SHA-256(public)[:16]: `fake/authz/verify.go:445-447` (fault `no-entry-rules`); counts capped at 16 keys
  and 64 trust entries `:461-464` (fault `no-entry-counts`). A list that repeats a
  (purpose, KID) pair, or holds a purpose not allowed for the role, is
  `inconsistent` (`:485-498`, fault `no-appliance-rules`).

### 2.4 Decryption, header parsing, untrusted bytes
- `agehead.Parse` (`agehead/agehead.go:86-126`) takes untrusted ciphertext:
  strict canonical unpadded base64 (`:56,69-72`), 32-byte values, 1..64
  stanzas, no repeated share or wrapped key, MAC line present, payload at
  least nonce + one tag. Only `X25519` stanzas pass. The MAC value is parsed
  and thrown away (`:117`).
- `ageopen.Key.Open` (`ageopen/ageopen.go:74-94`): `age.Decrypt`, then
  `io.ReadAll` so a bad later chunk fails; "no stanza for this key" is mapped
  to `ErrNotForThisKey` (`:80-83`).
- `fake/opener`: identity file read and required to be exactly 74 bytes
  (`fake/opener/main.go:99-110`, length test at `:108`); decrypt `:341`; plaintext is then taken
  apart and the content digest compared (`:362-371`); a small-order key among the
  manifest-signing trust entries or among the control record's keys makes the config
  invalid (`:93-97`, `weak`; fault `no-small-order`). Fault `trims-identity` (`:104`).
- `contract` package record: ciphertext SHA-256 and size against the manifest
  (`contract/records.go:428-432`); bundle digests of manifest and receipt
  (`:495-496`).
- CBOR decoders on untrusted bytes: `contract/cbor.go`,
  `fake/authz/cbor.go` (`records/cbor.go` only encodes) (limit and depth at `:107,233`, trailing bytes `:247`,
  canonical check `:250`).
- Judge input parsers: `judge/line.go` (`ParseLine`), `judge/object.go` (`ParseObject`), `parseReady` (`judge/running.go:280`); each has a fuzz target, see 4.

### 2.5 TLS
- `netkit` server: TLS 1.3 minimum, `RequireAndVerifyClientCert` plus an
  exact-DER pin on the client's certificate (`netkit/server.go:94-107`). An
  `OldTLS` option drops to TLS 1.2 for tests (`:109-111`).
- `netkit` client: TLS 1.3 min, X25519 and P-256 only, pins the server's exact
  DER (`netkit/client.go:97-112`; it also sets `RootCAs` and `ServerName`, `:103-104`), optional old TLS (`:113-115`), client
  certificate shown regardless of what the server asks for (`:116-122`).
- `fake/receiver`: TLS 1.3, `RequireAnyClientCert`, verification done by hand in
  `VerifyConnection`: exact pin, then chain verify with ClientAuth EKU
  (`fake/receiver/main.go:153-195`). Curves X25519 only "quick" (`:162`).
- `fake/kit` client: `InsecureSkipVerify: true` with all checking in
  `VerifyConnection` (`fake/kit/client.go:124-130`, nolint comment at `:127`):
  pin by exact DER, chain, DNS name, ServerAuth EKU, time (`:82-113`);
  name check against the drop's names (`:34`, `:115-122`).
- Certificates: CA valid from -72h, leaf from -1h to +24h
  (`netkit/certs.go:104-105,123`; the CA's end is the template's +24h too); `Expired()` option (`:63-70`); CA has
  `KeyUsageCertSign` only (`:125`); leaves `KeyUsageDigitalSignature` (`:147`),
  server EKU (`:167`) or client EKU (`:175`).

### 2.6 Secret-in-clear scanning (not cryptography)
- `leak.Scanner.Add` registers a secret (`leak/leak.go:61`); `Find` (`:82`) and
  `Check` (`:102`) look for 16-byte samples, one every 4096 bytes plus the
  last (`Sample`, `Every`, `:30-35`). Files read with `O_NOFOLLOW|O_NONBLOCK`
  (`:166`). SHA-256 of searched contents caches "clean" files (`:146-156`).

## 3. Invariants the code relies on

1. The acceptance keys the tests configure are meant to be generated at run time
   from `crypto/rand` (docs/ACCEPTANCE.md section 2.6). `records.KeyFromSeed` is
   documented as for the golden vectors only (`records/records.go:91-93`), but it
   is also the way the fakes build a signing key from a seed file (see 2.1), and
   `contract/golden_test.go:185` builds keys from SHA-256 seeds. Whether every
   configured key is random was not traced.
2. The only recipient algorithm is X25519, and the only signature algorithm is
   Ed25519 (`records/records.go:40-41,59-64`, `agehead.go:22-24`). `Algorithm(purpose)`
   returns X25519 for the two recipient purposes and Ed25519 for all others.
3. KID = SHA-256(public)[:16]. A trust entry whose KID differs is
   `inconsistent` (`fake/authz/verify.go:445-447`).
4. The signature covers exactly `["Signature1", protected, h'', payload]`
   (`records/records.go:121-123`), and the protected header is exactly
   `{1:-8, 4:kid}`.
5. The judge's `contract` verifier and `fake/authz` each have tests that use the
   golden vectors (these tests were not run; `contract/golden_test.go:111`, `fake/authz/verify_test.go:68-110`);
   no test found compares the two directly.
6. The code assumes `age` (v1.4.0) does the key agreement, key wrap, header MAC and payload
   AEAD work (library behaviour not read for this dossier). `ageopen` and `agehead` assume the binary header layout
   `-> X25519 <b64 32B>\n<b64 32B>\n ... --- <b64 32B>\n` with exactly 32-byte
   bodies (`agehead.go:22-27,60-81`), and a payload of
   16 + n + 16 per started 64 KiB chunk (`:47-53`). This holds only while
   age writes no stanza body of another length and no grease/extra stanza.
7. The public key age derives from the private key equals the stdlib's
   (`ageopen.go:54-58`).
8. The code assumes (age's parser was not read) that the private key's text form is the only form age takes, so identity files
   are exactly 74 bytes (`fake/opener/main.go:108`): "AGE-SECRET-KEY-1" (16)
   + 58 data characters, upper case (`ageopen.go:50`), with no newline.
9. Test run time is within a clock where certificate validity (-1h..+24h)
   covers the run (`netkit/certs.go:104-105`).
10. A secret is random at the sampled places, so a 16-byte match is not by
    chance (`leak/leak.go:29-31`); a secret shorter than `Sample` is refused
    (`TestAddRefusesAShortSecret`, `leak_test.go:90`).
11. The Bech32 encoder is only an encoding with checksum
    (`ageopen.go:120-122`), yet a wrong one would make key files age refuses
    or, worse, make the test judge with another key. `:54-58` compares the recipient
    string age derives with the one the encoder writes for the stdlib public key;
    it is the only such check found in the non-test code (`TestBech32AgreesWithAge`, `ageopen_test.go:23`, is a test of it).

## 4. What tests and fuzz tests cover, and what they do not

Fuzz targets found (`grep "^func Fuzz"`): `agehead.FuzzParse`
(`agehead_test.go:163`), `fake/authz.FuzzVerify` (`verify_test.go:179`),
`contract.FuzzDecode` .. `FuzzVerifyBundle` (`golden_test.go:385-418`),
`cdssim.FuzzParseRecord` / `FuzzRewrite` (`cdssim_test.go:117,133`),
`judge.FuzzParseLine`, `FuzzParseObject`, `FuzzParseReady`.

Tests that exist (by reading names and bodies; not run, and not a judgement that coverage is adequate):
- `agehead`: what real age writes (`TestWhatAgeWrites`, `:48`), payload length
  (`:82`), refusals (`:115`), fuzz asserting that a refused input gives a zero
  header and an accepted one is in range (`:163-181`).
- `ageopen`: one Bech32 vector, with an empty data part (`ageopen_test.go:15`), and agreement with age (`:23`; it checks that age parses the encoder's recipient and that the lengths equal),
  identity text (`:41`), seal/open round trip (`:56`), changed payload refused
  (`:82`), key of another length refused (`:99`).
- `contract`: golden vectors, bundles, writers against vectors, ciphertext
  mismatch (`golden_test.go:111-323`), `records` against the vectors
  (`records/golden_test.go:66,104`).
- `fake/authz`: vectors, small order (`verify_test.go:111`), parse (`:149`).
- `netkit`: pinned pair, refused peers, expired and name cases
  (`netkit_test.go:57-158`).
- `leak`: Find, changed file, short secret, Check (`leak_test.go:25-97`).
- The self-tests (`self_*_test.go`) are meant to run each fake with each named fault
  so the judge can be seen to catch it (not traced fault by fault here).

Not covered, or covered thinly (facts from reading; confirm by running):
- `contract.fuzzed` only asserts that an error has a code (`golden_test.go:378-383`);
  it does not assert rejection of unsigned or altered input (the bundle target, `:424`, asserts the same). `fake/authz.FuzzVerify`
  asserts rejection of authorizations only with an empty trust list (`verify_test.go:187`), so the
  signature-check path with a real key is not fuzzed.
- No fuzz for `ageopen.Key.Open` or `Seal` (untrusted ciphertext goes to
  age, whose own tests are out of tree). No fuzz for `fake/opener` identity
  parsing, `kit.KeyPair`, `kit.Certificate`. AGENTS.md convention says exported parsers of untrusted
  input have a fuzz test. Whether these count as exported parsers of untrusted
  input is for the reviewer.
- `agehead` does not check the header MAC or the payload nonce (non-zero trailing
  base64 bits are refused by `Strict()`, `agehead.go:56,73`); a test cannot show the
  ciphertext opens from it.
- No test found that a non-canonical (S >= L) Ed25519 signature is rejected by
  the verifier the judge relies on; only the fault `malleable-signature` and
  the stdlib's behaviour.
- No test that a key of a purpose cannot sign a record of another purpose other
  than through the `purposes` filter at `contract/records.go:267` and the
  fake's faults `any-purpose`, `any-trusted-key`.
- TLS 1.2 refusal is tested through the `OldTLS` option (`netkit/netkit_test.go:106`,
  `:144-152`: the client refuses a TLS 1.2 server, and that server answers a TLS 1.2
  client) and the `allows-tls12` fault. No test found for cipher or curve selection; curves are narrowed to X25519 (and
  P-256 on the client) for speed (`netkit/client.go:99-102`, `fake/kit/client.go:129`,
  `fake/receiver/main.go:162`).
- `leak` finds only unmodified copies at sampled offsets; the header says a
  secret that is compressed, encoded or cut finer is not found
  (`leak/leak.go:8-11`).
- Hybrid post-quantum recipients: nothing here handles them; `agehead` refuses
  any stanza but `X25519` (`agehead.go:22-24`), and `ageopen.Seal` calls a
  deprecated constructor (`ageopen.go:100`, `//nolint:staticcheck` comment cites D-19).

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- **D-19** (Provisional): key provisioning and rotation. The owner's chosen
  direction is hybrid post-quantum age recipients (ML-KEM-768 with X25519,
  age v1.4.0); X25519 stays what the code does until a task, a contract change
  and a person's cryptographic review say otherwise. This tree is X25519 only
  (`agehead.go:22-24`, `ageopen.go:100`, `records.go:59-64`). The request
  `D-19` on naming the recipient key in the label is the base commit 9c57a4e (origin/main has moved since).
- **D-32** (Decided): judging results from outside the change's process is not
  yet built; until it is, a passing gate finds mistakes, not forgery, and a
  person reviews every change.
- **D-39** (Provisional): judged tests fail a run whose output holds a
  registered secret; the contract changes first; how much of a key is enough
  to fail is open. `leak` implements the sampling now.
- **D-16** (Provisional): promotable LOW packages are encrypted to both
  recipient sets. The tests that open packages (`opened_test.go`) and
  `lowScene` (`at33_test.go:57-61`, used at `:113,194,263`) depend on this: `opened_test.go:83,157-161` has the promotable-LOW cases, `lowScene` is a LOW package for both sets.
- **D-08** (Provisional): the 64 MiB ceiling used as `records.ParserCeiling`.
- **D-13** (Open): how sensitive provenance appears on the label; the label is
  plaintext for synthetic data only.
- **D-06 / D-33** (Decided) shape the contract the verifiers check.
- **D-03, D-04, D-05, D-01** (Provisional): no hardware; `cdssim` is a software device.
- **D-14** (Provisional): SOURCE's local policy file is the release authority.

## 6. Questions for the reviewer

1. `agehead` accepts only `X25519` stanzas of exactly 32-byte bodies and
   ignores the header MAC. Is it acceptable that a test judges "how many
   recipients" from a header it does not authenticate? What does the judge do
   with the count?
2. `agehead.Parse` rejects duplicate shares and duplicate wrapped keys
   (`:108-110`). Can it detect "the same recipient twice"
   (fault `one-key-repeated`), given two stanzas to one key have different shares
   (the shares are the stanza's ephemeral public keys, which differ per stanza)?
3. The Bech32 encoder in `ageopen` is local code (`:123-167`). Is the
   comparison at `:54-58` enough to rule out a wrong checksum or wrong
   grouping, and is hand-written encoding acceptable under rule 7 here?
4. `NewRecipientKey` (`records/records.go:108`) drops the private key. Are there
   tests that rely on keys nobody can open to prove "not encrypted to this key"?
5. Is trying every candidate with the same KID (`fake/authz/verify.go:293-299`)
   the intended rule? A repeated (purpose, KID) pair in one list is already
   `inconsistent` (`:490-496`); the same KID under two purposes is not.
6. Why do the three small-order lists differ (7 encodings in `fake/authz/verify.go:506`;
   one in `fake/kit/output.go:98` and in `fake/source/main.go:181`)? Does the product reject the same set?
   In `fake/opener`, `kit.SmallOrder` is applied to every key of the control record,
   whatever its purpose, and to manifest-signing trust entries (`fake/opener/main.go:93-95`).
7. Neither verifier here has its own check for a non-canonical signature scalar; both
   call the standard library. Is that the behaviour the contract wants (PROTOCOL.md)?
8. `fake/kit` sets `InsecureSkipVerify` and verifies in a callback
   (`fake/kit/client.go:127`). Which paths of that callback (pin, chain, name,
   EKU, time) need your review, including the faults that skip each part? Does the
   callback also run on session resumption?
9. TLS curves are narrowed for speed. Does that narrow what the self-tests
   show about the product's own TLS settings (D-19 hybrid key share)?
10. The certificate CA key is ECDSA P-256 and certs are valid -1h..+24h
    against `time.Now()` (`netkit/certs.go:104-105`), though the product tests use an
    injected clock (`expiry-by-test-clock` faults). Which clock decides
    expiry in the judged runs?
11. `fake/control/main.go:181-188` and `records.NewTransferID` set UUIDv7 bits by
    hand; the first uses `time.Now()` for the time field, the second a value from
    the seed. Do other tests rely on the time field being the real time, and on
    the random bits being unpredictable?
12. `leak` samples one 16-byte window per 4096 bytes. For D-39, is that an
    acceptable floor for "a private key is in the output"? Keys here are
    74 bytes of text; is a key in output always long enough to contain a sample
    at an offset that is searched (`leak.go:Find`)?
13. Which of the unfuzzed untrusted-input parsers in section 4 should have a
    fuzz test under AGENTS.md's convention?
14. D-32 says judging from outside the change's process is not yet built. Which of the secret-handling
    code paths here (private keys passed in files, `ageopen.Key.Identity`)
    could be read by the program under test, and is that a problem for
    forgery rather than for mistakes?
15. Hybrid recipients (D-19): which of `agehead`, `ageopen.Seal`, `records`
    `Algorithm`, and the `74` length check would have to change, and in what
    order should the tests change before the product does?
