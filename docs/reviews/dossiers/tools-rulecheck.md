# Review dossier: tools/rulecheck

**This is NOT a review.** It collects facts, with file:line, to help a human cryptographic reviewer. It makes no claim that anything is secure. Source: origin/main at 9c57a4e. All paths are under tools/rulecheck/ unless stated.

## 1. What it does

- A command, `rulecheck`, that mechanizes AGENTS.md rules 3 to 7 (main.go:1). Run by `make` at Makefile:360 (`rulecheck lint`, inside target `verify`) and Makefile:426 (`rulecheck judged`, inside target `verify-judged`). Its task is T-012 (tasks/tasks.toml:115-121).
- `lint` (lint.go:28): reads source with go/parser and go/types, reports test-skip, test-sleep, test-retry, test-network (rules 5, 6) and `crypto-outside-internal-crypto` (rule 7).
- The rule-7 part is only an **import check**: any file outside `internal/crypto/` that imports `crypto`, `crypto/...`, `golang.org/x/crypto`, or a listed library of primitives is reported (lint.go:56-68, 140-163). It does not look at what code does. A hand-written cipher using no listed import is not reported.
- `judged` (judged.go:77; dispatched from main.go runCommand): rule 3, compares tests under tests/acceptance/ with BASE's copy. Not about cryptography.
- Exit 0 none, 1 findings, 2 could not run (main.go run and runCommand, lines 162-219).
- Exceptions under `tests/acceptance/`: standard-library `crypto/*` and exactly `filippo.io/age` (lint.go:80-82; basis docs/requests/T-040.md, T-012.md). Nothing below `filippo.io/age` is allowed there.

## 2. Where it handles keys, nonces, signatures, untrusted input

- Keys, nonces, signatures: **none** found; the package source has no cryptographic operations by this dossier's reading. Its only crypto-related content is the list of import paths (lint.go:56-68) and the acceptance allowance (lint.go:80-88).
- Untrusted input, i.e. the source tree being checked (a change under review may be written by an agent; this is an observation about who writes the input, not a claim about how the tool copes):
  - Directory walk and `.go` parse, imports only: lint.go:98-130 (`parser.ImportsOnly|ParseComments`, line 116); a parse error fails the check (lint.go:117-119).
  - Import string unquote: lint.go:150-153; error fails the check.
  - Second pass (importedFindings, lint.go:205-237) over files the walk did not read (testdata, vendor, `_`/`.` dirs), for packages of the main module that `go list` reports; it reads their imports only.
  - Runs `go list -deps -test -export -json ./...` as a subprocess in the checked root: lint.go:282-291; decodes JSON at lint.go:296-306. `-export` compiles the packages, so the go command acts on the checked tree's go.mod and, for cgo packages, may run the C toolchain (not tested here); the code comment says a package that does not build fails the listing (lint.go:279-281).
  - Type-check of test files against export data from `go list`: lint.go:312-469 (opens `p.Export` at lint.go:441); any type error returns an error (lint.go:456-458).
  - `judged`: walks the head and BASE tests/acceptance trees, `Lstat`s tests/ and tests/acceptance/ (judged.go:139) and rejects symbolic links met in the walk (judged.go:155-157; test at judged_test.go:839), parses with full object resolution (judged.go:173); `-base` must be an existing directory (judged.go:84).
- Walk skips: `.`/`_` prefixed dirs, `testdata`, `vendor` (lint.go:49-52). Files there are read only via importedFindings.
- Path handling: `relPath` via filepath.Rel then ToSlash (lint.go:239-245). Exemption of `internal/crypto/` is a string prefix on this relative path (lint.go:141); acceptance is a prefix on `acceptanceDir + "/"` (lint.go:86-88).

## 3. Invariants the code relies on

- Import paths are matched as exact or `prefix + "/"` (lint.go:63), so `filippo.io/csrf`, `hash/crc32`, `math/rand/v2` are not flagged (asserted in rules_test.go:781-796, which imports `math/rand/v2`, not `math/rand`).
- Relative paths are rooted at the process working directory (main.go:183 `os.Getwd`); `lint` takes no path argument (main.go usage).
- Any import alias, blank or dot import is read from the spec path, so the form does not matter (lint.go:149-154).
- The list of "libraries of primitives" is hard-coded and closed: filippo.io/{age,bigmod,edwards25519,hpke,keygen,mlkem768,nistec}, github.com/cloudflare/circl, github.com/ProtonMail/go-crypto, golang.org/x/crypto (lint.go:58-61). An unlisted library is not seen (acknowledged in main.go doc "crypto: an unlisted library, cgo, go:linkname, or a helper under tests/acceptance/ that code elsewhere imports").
- Findings in `internal/crypto/` are never reported (lint.go:141-143); this tool does not examine that package.
- A file under tests/acceptance/ is exempted by location only (lint.go:86-88, 147-154); helpers there that other code imports are not tracked (main.go:76-77).
- Failures to parse, list or type-check return errors (lint.go:117-119, 456-458), which main.go:208-210 reports as exit 2; no test is cited here for each path.

## 4. Test and fuzz coverage

Tests: lint_test.go, rules_test.go, retry_test.go, judged_test.go (91 Test/Fuzz functions by `grep -c '^func \(Test\|Fuzz\)'`: judged_test 24, lint_test 10, retry_test 1, rules_test 56).
- Rule 7 covered:
  - TestLintCryptoLibraries (rules_test.go:781): x/crypto, circl, age subpackage outside acceptance, non-crypto lookalikes, an import reached only through testdata (q/testdata/hidden, `crypto/md5`), and a file with `//go:build never`.
  - TestLintAcceptanceExceptions (lint_test.go:161-207) and TestLintAcceptanceMayImportAge (lint_test.go:212 on): std crypto allowed under tests/acceptance/, `golang.org/x/crypto/sha3` still reported there, `filippo.io/age` allowed, `agessh`/`armor` etc. not, lookalike directories `tests/acceptance-other/` and `cmd/p/tests/acceptance/` not exempt.
- Fuzz: **one** fuzz test, FuzzJudged (judged_test.go:161), which feeds arbitrary BASE and head Go source to `judged` and asserts nothing about the outcome (`_, _ =` at line 173; result ignored, so only a panic or a failed setup fails it). Seeds at 162-167.
- NOT covered by any fuzz test: `lint`, `cryptoImports`, `isCryptoImport`, `sourceFindings`, `goList` JSON decoding, `importedFindings`. AGENTS.md convention says every exported function parsing untrusted input has a fuzz test; these are unexported, so the rule does not literally apply (facts only; reviewer may judge).
- Not shown by tests (grep of the test files found none; verify): cgo import of crypto (`CgoFiles` are listed at lint.go:215 but no rule-7 test seen), `go:linkname`, vendored copies of a listed library, import-path case or `replace` directives renaming a module, a listed library reached via a module rename, symlinks in `lint`'s walk (the symlink test and rejection exist only for `judged`: judged.go:155, judged_test.go:839).
- Mutation and coverage floors are gate matters (D-28, D-29), not shown here.

## 5. Decisions it rests on

- No D-record is cited in tools/rulecheck source (grep of tools/rulecheck/*.go for `D-[0-9]` found none). Related, from docs/DECISIONS.md:
  - D-19 (Provisional): key provisioning; direction is hybrid post-quantum age recipients with `age` v1.4.0; lint's allowance of `filippo.io/age` only under tests/acceptance/ is independent of it. Any production use of age belongs behind `internal/crypto`.
  - D-32 (Decided): how the gate learns an acceptance test's result; "not yet built", "a passing gate finds mistakes, not forgery" (DECISIONS.md:46). This tool is a source-reading check of that kind; the T-040 request cites D-32 (as "stays Open", T-040.md:124, 156, which differs from the Decided status in the register), D-11, D-13, D-28, D-29.
  - D-28/D-29 (Provisional): coverage and mutation floors on the lines and functions a task changes (DECISIONS.md:42-43); the dossier did not check how the gate applies them to this package.
  - D-31 (Decided): network only for setup; `go list` here may need modules already downloaded; the register says whether the gate enforces D-31 "has not been verified" (DECISIONS.md:45).
- Rule basis is AGENTS.md rule 7 and the approved exceptions in docs/requests/T-040.md and docs/requests/T-012.md (T-012 is role `lead`).

## 6. Questions for the reviewer

1. Rule 7 says "no custom cryptography". The tool checks imports only. Is an import check an acceptable mechanization, given that hand-rolled primitives (XOR streams, own hashing, `math/big` modular arithmetic, `hash/*`, `subtle`-free comparisons of secrets) raise no finding?
2. Is the closed list at lint.go:58-61 complete for the libraries a contributor might reach for (e.g. `golang.org/x/crypto` is prefixed so covered; what of `github.com/golang-jwt`, `gopkg.in/square/go-jose`, `github.com/minio/sha256-simd`, `lukechampine.com/blake3`, `github.com/zeebo/blake3`, `crypto`-named modules, `crypto/internal` via linkname)?
3. cgo (`import "C"` calling OpenSSL) and `//go:linkname` are acknowledged blind spots (main.go doc). Is that acceptable for this system?
4. The `filippo.io/age` allowance under tests/acceptance/ (lint.go:80-82): is exempting the whole directory by prefix right, given helpers there are not tracked when imported elsewhere? Who may edit tests/acceptance/ (protected path rules)?
5. `go list -export` builds the checked tree (lint.go:282). Is running a build of untrusted source in the gate environment acceptable, and does it have network (D-31)?
6. Only FuzzJudged exists and it asserts nothing about results (judged_test.go:173). Should the import scanner have a fuzz test?
7. The `internal/crypto/` exemption is a path prefix (lint.go:141). Could a directory named so inside another module path, or generated files, evade or abuse it? (Tests cover only the acceptance lookalikes.)
8. Does anything depend on D-19 changing the allowed set (e.g. mlkem or hpke packages, listed at lint.go:59-60, being needed by the planned hybrid scheme inside `internal/crypto`)? Those remain permitted only there.
