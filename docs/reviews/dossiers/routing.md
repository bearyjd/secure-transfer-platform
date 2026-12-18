# Review dossier: internal/routing

**THIS IS NOT A REVIEW.** It is a list of facts, with file:line, to help a human cryptographic reviewer. It says nothing about whether the code is correct or secure, and it must not be cited as an assessment.

Base: origin/main at 9c57a4e (a detached worktree of it; the fetch did not move it). Files: internal/routing/routing.go (221 lines), internal/routing/recipients.go (130), tests routing_test.go (289), recipients_test.go (256), quality_test.go (111). Synthetic data only.

## 0. A fact about the brief

The package does not call any crypto verify function. `grep` of routing.go and recipients.go finds crypto use only at recipients.go:53 (`crypto.NewRecipient`), :60 (`crypto.Encrypt`), and the types/constants `crypto.Recipient`, `crypto.Level*`, `crypto.PublicKeySize`, `crypto.MaxRecipients`. Nothing in the package verifies a signature or reads a nonce. Signing and opening of the package are in internal/manifest (`manifest.Build` at internal/manifest/package.go:42, `manifest.Open` at :86), called from cmd/source/send.go:183, :199 and cmd/source/retry.go:128.

## 1. What it does

Package doc: routing.go:1-13. It has two parts.

1. Flow directories (routing.go). Maps a route to a spool subdirectory, `route-high` or `route-low` (routing.go:35-36; `Flow` at :61-70, any value other than exactly HIGH or LOW gives `errRoute`). `Directories` (:76-83) returns the spool and each flow's dir, sent/ and rejected/ by plain concatenation. `OpenFlow` (:116-151) opens a flow directory, `Look` (:162-180) and `IsRejected` (:183) report whether `<transfer id>.pkg` is present in the flow dir, rejected/ and sent/, and `Look` (package func, :206-221) wraps both. It only reads the spool; writing is the CDS adapter's (:9-12).
2. Recipient keys (recipients.go). `ReadKeys` (:36-71) turns the appliance trust entries of purpose recipient-high/recipient-low into usable keys per level. `Keys.Select` (:98-130) picks the recipients for a package: HIGH gives HIGH keys only; LOW not promotable gives LOW keys; LOW promotable gives HIGH keys then LOW keys (D-16). A level needed with no key is refused `NO_RECIPIENT` (:116-117). More than `crypto.MaxRecipients` (64, internal/crypto/encrypt.go:25) is an error (:125-126). `PublicKeys` is sorted bytewise (:128).

Callers outside the package: cmd/source/checks.go:88 (Directories), :129 (ReadKeys); cmd/source/send.go:69 (Select), :128-129 (Routes, Look), :161 (`seal` takes a `routing.Selection`) and :175 (`crypto.Encrypt(to.Level(), sealed, to.Recipients)`), :223 (Flow); cmd/source/retry.go:101, :144 (Select), :169 (OpenFlow); cmd/source/status.go:44; internal/manifest/manifest.go:13 (comment only).

## 2. Where it handles keys, nonces, signatures or untrusted input

Keys
- recipients.go:19-28: `Keys` and `key` hold `crypto.Recipient` plus the raw 32-byte public key.
- recipients.go:37-39, 47-52: reads `config.Trusted` entries; purpose switch at :41-48 (other purposes skipped silently, `continue` at :47). Level is derived from the purpose string only.
- recipients.go:49-52: a map from raw public key to purpose; the same key under both recipient purposes is refused (error at :50). Same key twice at one level is not refused; it is appended twice (:64-68). The comment at :35 says the comparison "cannot show who holds a key".
- recipients.go:53: `crypto.NewRecipient(entry.Purpose, entry.Algorithm, entry.PublicKey[:])`. Canonical-encoding, algorithm and length checks are done there (internal/crypto/encrypt.go:66-100), not here.
- recipients.go:57-63: a one-byte test encryption to each key, to find keys that only `Encrypt` refuses (the code comment at :57-59 says only that some keys are refused only on encryption; internal/crypto/encrypt.go:65 names low-order points as refused by `Encrypt`). Output is discarded.
- recipients.go:102-123: the selection; within a level, keys come back in the order of `config.Trusted` in `Recipients`; for LOW promotable the HIGH set comes first, then the LOW set (:108, loop at :115-123), whatever the order in `config.Trusted`. `PublicKeys` is sorted bytewise (:128). The two slices therefore need not be in the same order.
- recipients.go:17-18 doc: which keys a package is encrypted to "is a cryptographic choice that a person has to confirm" (docs/requests/T-006.md item 3).
- recipients.go:87: `crypto.Level(s.Route)` is a direct conversion of the route string to a level.

Nonces: none in this package.

Signatures: none in this package (see section 0).

Untrusted input
- routing.go:61: `Flow(route)`: exact string compare against two values; anything else gives an error. Route values reach it from the authorization record and the journal.
- routing.go:116-151 `OpenFlow(spool, route)`: `spool` is a caller path.
  - :121 refuses empty spool.
  - :124 builds `spool + "/" + name`, nothing cleaned.
  - :125 `os.Lstat`; absent or ENOTDIR gives FLOW_UNAVAILABLE (:126-128); other Lstat errors are faults (:129-131); a non-directory (including a symlink) gives FLOW_UNAVAILABLE (:132-134).
  - :137 `os.OpenRoot(path + "/.")`, which follows a link if one has appeared since the Lstat; :143-149 `os.SameFile(seen, opened)` is compared, and if they differ the function returns FLOW_UNAVAILABLE wrapping `errChanged`. No test was found that changes the directory between the Lstat and the open (section 4).
  - The spool itself may be a symlink (:108-109; test routing_test.go:143).
- routing.go:162-200 `Look`/`lookup`: all lookups go through `os.Root.Lstat`, links not followed (:192); a name is `id.String() + ".pkg"` (:163) with fixed `sent/`, `rejected/` prefixes. Lookup order: pending, rejected, sent (:165-176).
- routing.go:193 treats ENOENT and ENOTDIR as "nothing there"; other errors are faults (:196-198).
- routing.go:206-221 package `Look`: FLOW_UNAVAILABLE becomes `ok=false` and no error, except `errChanged` (:209), which becomes a fault; the fault is flattened to text (:214), so a caller cannot read a code from it.
- routing.go:76-83 `Directories`: pure string concatenation, no cleaning; used by cmd/source/checks.go:88-100 to keep SOURCE's state out of the spool.
- `Sight` (:87-97) fields speak of an entry of any type, except `SentFile` (:96, :178) which needs a regular file.

## 3. Invariants the code relies on

Statements found in code comments or docs (listed as facts; none was checked here as a guarantee):
- Two routes, none a default; nothing turns one into the other (routing.go:5-7).
- A HIGH transfer has the HIGH flow directory and HIGH recipients, or nothing (:7). A level with no key is never stood in for by another (recipients.go:93-96).
- Nothing read from a spool says anything was delivered; sent/ means submitted (:10-12, :94-96).
- An empty `Keys` refuses every route (recipients.go:15-16, :117).
- A flow directory name must be a directory itself, not a link (routing.go:110-111, :132).
- The comment at :156-158 says the device moves a package from the flow directory to rejected/ or sent/, and that looking in that order still sees a package that moves meanwhile. This depends on the device's behaviour (docs/CDS-INTEGRATION.md items 2 to 5 describe `sent/`, `rejected/` and a gateway moving accepted files), not enforced here.
- The comment at :102-103 says a held `FlowDir` keeps looking in the directory opened, whatever its name later leads to. One test is at routing_test.go:276-289.

Implicit, to check:
- `Select` does not check that `route` and `promotable` come from an already verified authorization; send.go:69 passes `record.Route` and `rule.Promotable`; retry.go:144 passes `entry.Route` (a journal entry, not an authorization record) and `rule.Promotable`.
- The route-to-level conversion at recipients.go:87 relies on the string values of `authorization.Route` and `crypto.Level` being equal; the test is at recipients_test.go:61 (encryption round trip); the comment at cmd/source/send.go:174 says the wrapper refuses a recipient that does not fit the signed route (the check in internal/crypto was not located for this dossier).
- Level of a key is the trust entry's purpose; nothing in a key says who holds it (internal/crypto/encrypt.go:64, comment).
- Duplicate-key detection (recipients.go:49-52) compares raw bytes and runs before `NewRecipient` (:53), so it sees the bytes as given, including ones `NewRecipient` then refuses; the function returns an error for those, so the map entry is not used afterwards.
- TOCTOU between OpenFlow and later writes by the adapter is not handled here; the Lstat/OpenRoot/SameFile sequence only covers the open.
- The "changed" refusal is coded FLOW_UNAVAILABLE internally (:148) but package `Look` turns it into a fault (:209); a caller of `OpenFlow` directly sees the code.

## 4. What the tests cover, and what they do not

Fuzz tests (AGENTS.md requires one for every exported function parsing untrusted input):
- `FuzzFlow` (quality_test.go:33): any string as a route; a name only for exactly HIGH or LOW; no name with an error.
- `FuzzFlowDir` (quality_test.go:54): any route, a sub-path of the spool, and planted entries (bitmasks); `OpenFlow` gives a dir or an error not both; `Look`, `IsRejected` and package `Look` agree with what was planted, only in the flow named by the route; for a valid route and the spool's own path, a failed open is always an error with a code (quality_test.go:77-78).
- `FuzzReadKeys` (recipients_test.go:230-256): any bytes as one key at either level: the test asserts that an accepted key is selectable at its own level, refused at the other level, and that encryption to it succeeds.

Unit tests: routing_test.go:44 (Flow names), :104 (Directories), :116 (only a directory itself opens, with `breakFlow` variants at :68), :143 (spool reached through a link), :154 (no spool), :169 (each place seen), :238 (no subdirectories), :253 (a link out of sent/ or rejected/ is a fault, not a refusal, not "absent"), :276 (FlowDir stays the opened directory). recipients_test.go:61 (Select encrypts to the route's recipients, per level and promotable), :124 (missing level gives NO_RECIPIENT and no recipients returned; zero `Keys`; routes "", "high", "MEDIUM" refused), :161 (bound of 64), :172 (all-zero, point one, top bit set, p, and a non-X25519 algorithm are refused), :208 (one key at both levels).

Not covered, from reading the tests (not exhaustive):
- A same-key-twice entry at one level (no test found in the files listed above).
- Trust entries of purposes other than recipient-high/low being ignored (the `continue` at recipients.go:47) beyond the cases that appear incidentally.
- Ordering of `Recipients` versus `PublicKeys`, and any dependence of downstream code on it.
- A race: a link planted between Lstat and OpenRoot (routing.go:125-148). `TestOpenFlowTakesOnlyADirectoryItself` and the fuzz test plant before the call; whether the SameFile branch (:147-149) is exercised was not determined.
- Time-of-check behaviour while the CDS device moves files (:156-158).
- Real device behaviour; tests use a temporary directory only.
- No test imports a real (non-synthetic) key, by rule.
- Fuzz tests have seed corpora run as ordinary tests; no result of an extended fuzz run was found in the repository.
- Platform: uses `os.Root` and `syscall.ENOTDIR`; behaviour on other operating systems was not examined.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- D-16, Provisional: "SOURCE encrypts promotable LOW packages to both recipient sets". This is what `Select` does (recipients.go:93, :107-108).
- D-19, Provisional (key provisioning and rotation): the register text says hybrid post-quantum age recipients are the chosen direction but nothing on main uses them; X25519 stays the behaviour until a task, a contract change and a person's cryptographic review say otherwise. `NewRecipient` accepts only X25519 and marks the age calls with a deprecation note (internal/crypto/encrypt.go, `nolint:staticcheck` lines). docs/requests/D-19.md existed before 9c57a4e (the base of this dossier); 9c57a4e appended a 50-line section to it, titled as a request on whether the label should name the recipient key (the file is 108 lines at that commit; a commit with the same title, 6085702, is on request/D-19-key-id-in-label and also adds 50 lines). That section was not read for this dossier beyond its title.
- D-06, Decided: file spool, clapet contract version 1 (docs/DECISIONS.md:20). The directory names `route-high`, `route-low`, `sent`, `rejected` are in routing.go:35-40 and docs/CDS-INTEGRATION.md.
- D-11, Provisional: each transfer sent twice; `retry` uses `OpenFlow`/`Look` (retry.go:101, :169).
- D-13, Open: exact HIGH and LOW handling policies, written by the owner before any real data.
- D-15, Decided: promotion is logical only (relevant to the meaning of `promotable`, which this package takes as an argument).
- docs/ACCEPTANCE.md section 10 (the reasons FLOW_UNAVAILABLE and NO_RECIPIENT; routing.go:26 says it is provisional); rows at ACCEPTANCE.md:429 (step 4), :1924 (step 8), :1930, :2029, and acceptance rows AT-08 (:2246-2249) and AT-10 (:2258-2262).
- docs/requests/T-006.md: owner answer 7 ("every trusted key of each level needed"), and item 3, which recipients.go:17-18 names as needing a person.

## 6. Questions the reviewer might ask

1. Is "every trusted key of a level" the intended recipient set, and is the cap of 64 across both sets in a promotable LOW package (recipients.go:125) acceptable? What happens operationally when it is exceeded?
2. The level is taken from the trust entry's purpose string. Is there any check elsewhere (internal/authorization/appliance) that an entry's key cannot be placed under the wrong purpose, given recipients.go:49-52 only catches the same key under both?
3. Why is the same key twice at one level allowed (recipients.go:64-68)? Does age behave properly with a repeated recipient, and does it change the recipient count against 64?
4. `Recipients` and `PublicKeys` are in different orders (recipients.go:128). Does anything compare or bind them positionally?
5. The test encryption at :60 uses `crypto.Encrypt` with a one-byte plaintext and discards output. Does that cost or leak anything (randomness use, timing), and does it cover every refusal `Encrypt` can make later?
6. `crypto.Level(s.Route)` (recipients.go:87): is a direct string conversion the right binding, and what refuses a mismatch if the two types diverge?
7. Does the open-time check in OpenFlow (routing.go:125-149) give the property the doc claims on every supported filesystem, including when the spool is a link or on a network mount? What is the intended behaviour if a flow directory is replaced after open?
8. Package `Look` turns a missing or non-directory flow into "shows nothing, ok false" (routing.go:206-211); callers `unused` (cmd/source/send.go:128-136) ignore `ok`. Is an absent flow correctly treated as "transfer id unused" there, given the later flow-ready check?
9. Is the reading order pending, rejected, sent (routing.go:156-158) still right if the device's moves are not atomic or if a package is copied rather than renamed?
10. Do error flattening at routing.go:214 and the distinction fault vs refusal match what docs/ACCEPTANCE.md section 10 expects of each case?
11. The package names are built from `id.String()` (routing.go:163). `TransferID.String()` (internal/authorization/authorization.go:67) is a hex encoding of 16 bytes with dashes, so every value gives 36 characters of hex and dashes; does anything else depend on that?
12. With D-19 moving toward hybrid post-quantum recipients, which parts of this package assume 32-byte X25519 public keys (`PublicKeySize` at recipients.go:26, 38, 83, 128)?
13. What extended fuzzing, if any, has been run on FuzzReadKeys and FuzzFlowDir, and with what corpus?
