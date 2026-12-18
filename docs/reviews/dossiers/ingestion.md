# Review dossier: internal/ingestion

**This is NOT a review.** It is a set of facts with file:line, gathered to help a human cryptographic reviewer. It makes no claim that anything is secure. Source: commit 9c57a4e (the cited files are identical at origin/main ea7ede5). Line numbers are for internal/ingestion/ingestion.go unless stated.

## 1. What it does
- Package of 135 lines, 2 exported functions (`MayTake` :43, `Take` :59) and 5 exported refusal codes (:33-37). Doc: :1-16.
- `Take(dir, name, limit)` returns the bytes of one regular file directly in the ingest directory, or a `*wire.Error` refusal, or a plain error (a fault) (:50-54).
- Per the docs it serves SOURCE's `--ingest` / `--item` (docs/ACCEPTANCE.md:1893-1909, section 10.4; steps 9-13 of 10.5 at ACCEPTANCE.md:1925-1929).
- Non-test caller in the repo: one, `send` at cmd/source/send.go:75, `ingestion.Take(a.ingest, a.item, s.config.MaxPackageSize)`; the result is passed as `content` to `seal` (:84), which passes it to `manifest.Seal(envelope, content)` (:170). The comment at send.go:73-74 repeats the "one reading" statement. tasks/tasks.toml:173 lists the path as part of T-050 (SOURCE service). Not checked for this dossier: whether `MaxPackageSize` can exceed `wire.ParserCeiling` (that would be a fault at :63).
- No signature, key, nonce, hash or encryption code in the package. Imports: errors, fmt, io, io/fs, os, strings, syscall, and `internal/authorization/wire` (:18-28). It only uses wire for `Code`, `Refusef` and `ParserCeiling`.

## 2. Where it handles keys, nonces, signatures or untrusted input
Keys, nonces, signatures: none in this package. The claim that the digest and the encrypted bytes come from one reading is made in ACCEPTANCE.md:1905-1906 ("review checks this"); that digest/encryption code is outside this package (the caller is cmd/source/send.go:72-84, :170).

Untrusted input:
- `name` (from `--item`): checked by `MayTake` :43-48 (non-empty, no "/" or NUL, no leading ".", no ".tmp" suffix). Called at :60.
- `limit`: must be 1..`wire.ParserCeiling` (:63-65; ceiling is 67108864 at internal/authorization/wire/record.go:17). Out of range is a fault, not a coded refusal.
- `dir`: empty is a fault (:66-68). Opened with `os.OpenRoot(dir + "/.")` (:70); `dir` itself may be a symlink (:50-51, tested at ingestion_test.go:96-104).
- Directory entry lookup: `root.Lstat(name)` :79; ENOENT/ENAMETOOLONG -> NO_INPUT (:81-83); other errors are faults (:84-86).
- Type check: only `Mode().IsRegular()` (:87-89).
- Size pre-check from Lstat size: `within` :90 (:127-135).
- Open: `root.OpenFile(name, O_RDONLY|O_NOFOLLOW|O_NONBLOCK)` :93.
- Identity check after open: `file.Stat()`, `IsRegular()` and `os.SameFile(seen, opened)` :107-114 (TOCTOU between Lstat and open).
- Content read: `io.ReadAll(io.LimitReader(file, limit+1))` :115, with a `//nolint:gosec` on the int64 conversion; length re-judged on bytes actually read :120.
- Return of bytes is a fresh slice from ReadAll; the coded refusals and the :113 fault are built from fixed strings plus `limit` (:61, :82, :88, :113, :130, :132). The faults that wrap an OS error with `%w` (:72, :76, :85, :95, :99, :109, :117) carry whatever that error says, which for `*PathError` from `OpenRoot`/`Lstat`/`OpenFile` includes the path (dir and/or name); :64 includes the ceiling.

## 3. Invariants the code relies on
- Name handling: `MayTake` (:43-48) rejects names with "/"; the file is opened through `os.Root` (:70). Whether that keeps every name inside the directory depends on `os.Root` in the Go toolchain (go.mod says `go 1.27.0`); no test here checks that (question 1).
- Symbolic links are not followed for the entry: Lstat + O_NOFOLLOW (:79, :93). `MayTake` refuses a name containing "/" (:43-48).
- Pipes: non-regular entries are refused before open (:87) and O_NONBLOCK is set at open (:93). The FIFO test (ingestion_test.go:160-185) goes through the Lstat refusal; no test swaps in a FIFO after Lstat.
- The read is wrapped in `io.LimitReader(file, limit+1)` (:115); read_test.go:62-66 checks the stop at limit+1, through `read` only. The limit applies to bytes returned (:56-58, :120).
- Hard links are not distinguished; the doc leaves it to installation (:12-13).
- A writer that modifies the file in place during reading can yield a mix of states; not prevented (:56-58). Writers are assumed to write under a temp name and rename (:5-6); this is a convention, not enforced.
- Empty content is refused (:129-130).
- The doc says nothing in the directory is changed (:9-10). The code calls Lstat, opens O_RDONLY, and reads (:79, :93, :115); this is from reading the code, not a test. TestTakeReturnsTheBytes (ingestion_test.go:73-94) checks only that entries and contents are unchanged. `root.Close`/`file.Close` errors surface as faults when nothing else failed (:74-78, :97-101).
- Race: the entry could be replaced after `Lstat` but before open; the code opens with `O_NOFOLLOW` at :93, and whether that is enough against a replacement by a symbolic link is question 1; the `SameFile` check at :112 is the only code that compares the opened file with the Lstat result (read from the code, not tested through `Take`). A replacement by another regular file with the same inode number/device cannot be ruled out by this code alone (facts only: SameFile compares device and inode).
- Refusal order in the code was compared by the dossier author with ACCEPTANCE.md 10.5 steps 9-13 (table rows at ACCEPTANCE.md:1925-1929); no test checks that correspondence. The code comment at :30-31 calls that section provisional; the word does not appear in 10.5's text itself (only D-07 is called provisional, at ACCEPTANCE.md:1895).

## 4. Tests and fuzz tests
Files: internal/ingestion/ingestion_test.go (221 lines), read_test.go (85 lines).
Covered:
- `MayTake` table (ingestion_test.go:54-71).
- Bytes returned (:73-94); symlinked directory (:96-104).
- Length bounds 1, limit-1, limit, limit+1, limit+2, 10x, empty, and limit 0 / ceiling+1 faults (:106-130).
- Bad names including "..", "sub/file", absolute paths, NUL, trailing slash (:132-149); refused whatever the directory (:147-148).
- Missing entry and a 300-byte name -> NO_INPUT (:151-157).
- Non-regular: symlinks (to outside file, relative, to same-dir file, dangling, to directory, to itself, to FIFO), directory, FIFO (:160-185).
- Directory faults: empty, missing, a file (:187-196).
- `read` (internal, read_test.go): file grown/emptied between Lstat and read, read stops at limit+1 (read_test.go:38-68); another file renamed over the name -> fault (read_test.go:70-85).
- `FuzzTake` (ingestion_test.go:199-221): fuzzes name and limit against a fixed directory with one file and two symlinks. Asserts: no bytes with an error; success only if `MayTake`, content equal, and length within limit.
Not covered (facts from reading the tests):
- Fuzz does not vary file content, file type, or directory; there is no fuzz of `dir`.
- No test of a race between Lstat and open (the replacement test calls `read` directly with prepared state, not through `Take`).
- No test of a hard link, a file growing during an in-flight read, or `Close` error paths (:74-78, :97-101).
- No test of a file larger than the limit that Lstat reports as small (only through `read`), nor sparse/special files such as /proc entries reporting size 0 (empty is refused at :129 on Lstat size, so such a file is refused before reading; not tested explicitly).
- No test of non-UTF-8/Unicode-normalisation names beyond what fuzz generates.
- No mutation or coverage numbers were run for this dossier.

## 5. Decisions it rests on (docs/DECISIONS.md)
- D-07 (:21) Provisional: a watched local directory fed with synthetic files; removable media later. The package doc cites it (:2-3).
- D-08 (:22) Provisional: maximum transfer size 64 MiB; ceiling in the contract equals it (ADR 0003). Used via `wire.ParserCeiling` (:63).
- ACCEPTANCE.md section 10.5 is described as provisional in the package comment (:30-31).
- D-13 (open) and D-26 (open) concern handling policy and retention; not referenced by the code. D-19 (key provisioning, provisional) is not relevant to this package, which holds no keys.
- AGENTS.md rule 8 (fail closed) is the stated rule. The code returns a refusal or fault for name (:60), type (:87-89), size (:90, :120, :129-130) and identity change (:112-114); whether that satisfies rule 8 is for the reviewer.

## 6. Questions for the reviewer
1. Is the Lstat -> OpenFile -> Stat/SameFile sequence (:79, :93, :112) sufficient against replacement of the entry, given that the name is resolved twice? Does `os.Root` in the pinned toolchain give the intended guarantee for `dir + "/."` (:70) and for a `dir` that is itself a symlink?
2. Hard links (:12-13) and in-place writers (:56-58) are explicitly left to installation. Is that acceptable, and where is it required to be written down? The statement "digest and bytes encrypted come from one reading" (ACCEPTANCE.md:1905-1906) depends on the caller using the returned slice for both; the one caller (cmd/source/send.go:75-84) passes the slice to `seal`, and whether `manifest.Seal` digests and encrypts that same slice was not checked for this dossier.
3. Does O_NONBLOCK on a regular file have any effect the reviewer cares about, and is the Lstat regular-file check enough for special files (device nodes, sockets)?
4. Limit semantics: `limit` above the ceiling is a fault, not a coded refusal (:63-65). Is that the intended class of error for SOURCE's exit codes?
5. A file of size 0 per Lstat is refused as empty before reading (:90, :129); is that right for files whose reported size differs from their content?
6. Is the fuzz test (fixed directory, name and limit only) adequate for AGENTS.md's rule that every exported function parsing untrusted input has a fuzz test, given `Take` also depends on directory state?
7. The package doc says errors name no content (:15); the limit and refusal text are fixed strings (section 2); faults that wrap OS errors can carry the dir or name (see section 2); does `send` (cmd/source/send.go:75-77 returns the error as is) or `main` print them? Not checked for this dossier.
