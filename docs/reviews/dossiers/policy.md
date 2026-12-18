# Review dossier: internal/policy

**THIS IS NOT A REVIEW.** It is a list of facts with file:line, made to help a human cryptographic reviewer. It makes no claim that anything is secure, correct or complete. Source: commit 9c57a4e (an ancestor of origin/main; every cited file was also checked to be byte-identical at origin/main ea7ede5, so the line numbers are for both), files `internal/policy/policy.go` (330 lines) and `internal/policy/policy_test.go` (373 lines). I could not run the tests (no `go` in this environment), so nothing below says the tests pass.

## 1. What it does

- Reads the SOURCE release policy file (docs/ACCEPTANCE.md section 10.3; ADR 0007; D-14 provisional) and answers one question: does the policy release a transfer whose authorization is already verified (policy.go:1-15, 310-330).
- `Parse(data)` (policy.go:86) turns bytes into a `Policy` or returns `POLICY_INVALID`. On error it returns the zero `Policy` (policy.go:89).
- `Policy.Rule(route)` (policy.go:294) returns a copy of the entry for HIGH or LOW; false for any other value or an absent route.
- `Policy.Release(a)` (policy.go:316) runs steps 5-7 of section 10.5: route present (ROUTE_NOT_PERMITTED), issuer listed (ISSUER_NOT_PERMITTED), `expires_at - issued_at` within `max_validity_seconds` (VALIDITY_TOO_LONG). It returns the route's `Rule` (issuers, max validity, max attempts, promotable).
- The package itself does no signature check, no key handling, no time check and no encryption. policy.go:315 says "It looks at neither the signature nor the time." The only imports of note are `authorization` and `authorization/wire` (policy.go:27-28).
- Callers: `cmd/source/checks.go:181-188` (`readPolicy`, reads at most `policy.Limit`), `cmd/source/send.go:64`, `cmd/source/retry.go:57`; also `cmd/transferctl/{config,devinit}.go` and tests import it. Callers use `rule.Promotable` to pick recipient sets (send.go:69, retry.go:144) and `rule.MaxAttempts` for retry (retry.go:70).
- The package doc says the policy "only narrows" and names no key, flow, directory or destination (policy.go:11-14).

## 2. Where it handles keys, nonces, signatures or untrusted input

- **Keys, nonces, signatures:** none in this package. The only identity-like values are issuer appliance ids (strings), compared against `a.Issuer` at policy.go:321. `a.Issuer` is "the appliance the signing key belongs to" (internal/authorization/authorization.go:78-79). That it is verified is the caller's job: `s.verifier.Verify(envelope)` at cmd/source/send.go:47 runs before `Release` at send.go:64; in `retry`, `authorized` (which calls Verify; called at retry.go:33, defined at send.go:41-52) runs first, then `Release` at retry.go:57, and a second Verify at retry.go:83 before the attempt is counted. `send` also calls Verify a second time at send.go:94.
- **Untrusted input: the policy file bytes** (policy.go:86-115). Order of checks:
  - size > `Limit` 65536 (policy.go:32, 96);
  - `utf8.Valid` (98);
  - `json.Valid` (102), which gives "one value, JSON white space around, no BOM" (comment 100-101);
  - `json.NewDecoder` with `UseNumber` (105-106) and the custom reader `read` (120-171);
  - trailing-data check by `decoder.Token()` expecting `io.EOF` (111);
  - `fromValue` (209) for the form.
- `read` (120-171): depth limit `mostDepth = 4`, checked when a delimiter opens (129; constant at 51); duplicate member names refused after the decoder has unescaped them (145); non-string name refused (141-144); keeps numbers as `json.Number`.
- `members` (175-191): unknown or missing members refused. `slices.Contains` is a linear scan on constant small lists.
- `number` (194-207): `ParseUint` plus re-format and compare to the original text, to refuse sign, fraction, exponent and leading zero; range check.
- `fromValue` (209-241): `policy_version` must be 1 (214); `purpose` compared to `"synthetic-test"` with `!=` on `any` (217); `routes` may hold only `HIGH` and `LOW`, each optional (220).
- `rule` (243-270): `max_validity_seconds` 1..`wire.MaxTime` (256; `MaxTime` = 253402300799 at wire/record.go:14); `max_attempts` 1..16 (259); `promotable` required for LOW only and a bool (245-247, 262-268); HIGH may not have it (extra member refused by `members`, 248).
- `issuers` (273-290): 1..64 entries, each a string passing `wire.ValidApplianceID` (`^[a-z][a-z0-9-]{0,31}$`, wire/record.go:126,131), no duplicates (284; O(n^2) at n <= 64).
- **Untrusted-ish input to `Release`:** the `authorization.Authorization` value (policy.go:316). `Route`, `Issuer`, `IssuedAt`, `ExpiresAt` are used. `Release` does not itself check that `Route` is valid or that `Issuer` is well formed; a non-route has no entry (policy.go:294-304) and an unlisted issuer is refused (321).
- Time arithmetic: `a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > MaxValiditySeconds` (326). Both are `uint64`; because of the `||`, the subtraction is evaluated only when `ExpiresAt > IssuedAt`.

## 3. Invariants the code relies on

- The caller verified the signature, the validity window (`CheckWindow`, authorization/verify.go:62-75, called at verify.go:158) and the envelope before `Release`. The package comment and doc say so (policy.go:310-315); the code does not enforce it. Nothing in the types stops a caller passing an unverified `Authorization`.
- `Authorization.Route`, `Issuer` come from the signed record (authorization.go:78-84 says `Route` is covered by the signature). If `Issuer` were not bound to the signature, the issuer check would mean nothing.
- The zero `Policy` releases nothing (policy.go:13-14, 76-81, 302-304); relies on `high`/`low` being nil.
- A refused parse returns `Policy{}` (policy.go:89), and callers must not keep a partial policy. `parse` returns an empty `Policy{}` on every error path.
- `Rule` returns a copy, with `Issuers` cloned (policy.go:305-306), so a caller's change to a returned rule does not reach the policy's own slice (one mutation is tested, TestRuleIsACopy).
- `Policy` fields are unexported; the only constructor is `Parse` (apart from the zero value).
- `Release` returns the entry of the authorization's own route and no other (policy.go:310-311).
- Encoding/json behaviour assumed: `json.Valid` rejects what RFC 8259 rejects, and the decoder's tokens give the unescaped string, so two spellings of one name are one name. The package does not test this against the Go version in use (go.mod not read in this dossier).
- Spec fit: step order 5, 6, 7 matches docs/ACCEPTANCE.md section 10.5 rows 5-7; I read the section 10.3 table next to `number`/`members` and saw the same bounds and member lists. That is a reading, not a check; the reviewer should repeat it.
- HIGH is never promotable by form: `promotable` is required only for LOW and any extra member is refused (policy.go:244-248); the fuzz test asserts it on accepted input (policy_test.go:368-369).

## 4. What the tests and the fuzz test cover, and what they do not

Covered (policy_test.go):
- `TestParseReadsEachRoute` (58): values read for each route; `promotable` true/false; HIGH not promotable; non-route values (`""`, `"high"`, `"low"`, `"HIGH "`, `"MEDIUM"`) have no rule.
- `TestParseRoutesAreOptional` (84): one route only, `routes {}`, and the zero `Policy`, which gives `ROUTE_NOT_PERMITTED` for both routes from `Release` (108-110).
- `TestParseAcceptsOtherSpellings` (114): surrounding white space, any member order, exactly 65536 bytes, widest validity, 64 issuers, 32-character id.
- `TestParseRefuses` (150): about 95 refusal cases (my grep count of map and table entries, not a run), each asserted to be `POLICY_INVALID` and to leave no rule for either route (255-262). Includes BOM, VT/FF/NBSP, trailing data, comments, over limit, not UTF-8, control characters, duplicate members, unknown members, wrong case, null, version variants, numbers as `1.0`/`1e0`/`-0`/over 64 bits, issuers edge cases (65 entries, duplicate, capitals, underscore, 33 chars, lone surrogate `\ud800`), nesting deeper than the form, and 20000 nested brackets (252).
- `TestRelease` (265): validity at and one second over the limit for both routes; HIGH with a LOW-only issuer; unlisted, empty and upper-case issuer; empty and unknown route; `expires == issued` and `expires < issued`; issuer is checked before validity; a refusal returns no rule; a success returns the entry of its own route (checked by `MaxAttempts` and `Promotable` only).
- `TestRuleIsACopy` (305): mutation of a returned rule does not change the policy.
- `TestExampleFile` (317): `config/source.example.yaml` (the file is JSON despite the name) parses and releases both routes.
- `FuzzParse` (333): seeds are 4; invariants checked: errors are always `POLICY_INVALID` and leave no rules; accepted data is at most `Limit` and `json.Valid`; accepted rules have 1-64 distinct valid issuers, attempts 1-16, validity 1..`MaxTime`; HIGH is never promotable.

Not covered, or not evident (facts only):
- Three "with an escape" cases do not contain an escape: at policy_test.go:120-122 the old and new strings are identical, and at 191 and 214 the "twice with an escape" cases are byte-identical to the plain duplicate cases. So the spec rule "two spellings of one name are a repeat" (docs/ACCEPTANCE.md 10.3) has no test that I can find that uses an escaped spelling. Check the raw bytes of the file; I read them with `cat -A` for 120-122 and saw no backslashes.
- No test of `Release` with `a.Route` valid but `a.Issuer` that is not an appliance id other than `""` and upper case.
- `TestRelease` does not check that `Release` returns a rule whose `MaxValiditySeconds` or `Issuers` match; only `MaxAttempts` and `Promotable`.
- No fuzz test for `Release` (its inputs are typed, not bytes).
- No fuzz harness check on `Rule` mutation, or on the number of allocations or time for adversarial input within 65536 bytes (limit is one size cap and depth cap 4; no timing test).
- Fuzz is a Go native fuzz target only; I did not find it wired into a script or workflow (grep of `.github/workflows/*` and `scripts/*.sh` for "Fuzz" returned nothing). The Makefile's `verify-quality` fuzz check (comment at Makefile:177-186; the target starts at 187) requires that a changed exported input-taking function is called by a fuzz target and runs none of the tests. Whether anything runs `FuzzParse` for more than the seed corpus is not shown here.
- No test that a caller verifies before calling `Release`; that is in `cmd/source` tests, which I did not read.
- No differential test against another JSON parser; behaviour on `json.Valid` and `Decoder.Token` edge cases rests on the Go standard library.
- No test with the three `Invalid`/`RouteNotPermitted`/etc. code values against the table in docs/ACCEPTANCE.md other than by the constants being used.
- Tests were not run by me.

## 5. Decisions it rests on (docs/DECISIONS.md)

- **D-14**, Provisional (DECISIONS.md:28): "Independent release authority: SOURCE's local policy file, changed only by reimaging". The package exists for this.
- **D-13**, Open (DECISIONS.md:27): exact HIGH and LOW handling policies. The package doc says it decides no handling rule (policy.go:5-9) and that SOURCE in a production environment must not release anything by it.
- **D-16**, Provisional (DECISIONS.md:30): LOW-to-HIGH encryption compatibility; the `promotable` member (policy.go:71-73).
- **D-19**, Provisional (DECISIONS.md:33): key provisioning and rotation. The policy names no key, so this is related only through callers that choose recipient sets from `Promotable`.
- Also cited: docs/requests/T-006.md item 6 (owner's answer on the test format; policy.go:5-8) and the refusal codes, described in the code as provisional (policy.go:34).
- The file form is "synthetic test" and `purpose` must equal `synthetic-test` (policy.go:45, 217).

## 6. Questions for the reviewer

1. `Release` takes an `authorization.Authorization` with no marker that it was verified. Is a type or a constructor that only `Verify` can make needed, or is the doc comment enough for you? Which `cmd/source` paths call `Release` and in what order relative to `Verify` (send.go:47 then 64; retry.go:33 then 57, with a second Verify at 83)?
2. Is the issuer string in `Authorization.Issuer` bound by the signature the verifier checks, and does the verifier check that the key belongs to that issuer in the trust file? This package assumes both.
3. The policy file has no signature or integrity check; D-14 relies on file placement and reimaging. Is that acceptable for the threat model, and where is it written down? (ACCEPTANCE.md 10.3 says how it is installed and protected is not part of the interface.)
4. Does the reading approach (`json.Valid`, then `Decoder.Token` with a hand-written walker) refuse everything section 10.3 says it must, in the Go version pinned? In particular unescaped-name comparison for duplicates, lone surrogates in strings (test at policy_test.go:221 uses `\ud800` in an issuer, which would be refused by the id pattern in any case), and invalid UTF-8 in escapes.
5. The duplicate-escape tests listed in section 4 appear not to contain escapes. Should a test with real escapes exist?
6. `Release` accepts any `MaxValiditySeconds` up to 253402300799 (year 9999). Is a policy that allows effectively unbounded validity acceptable, given that policy "only narrows"?
7. `ExpiresAt <= IssuedAt` is reported as `VALIDITY_TOO_LONG` (policy.go:326). Is that the code the contract wants, or should the verifier have already refused it?
8. `MaxAttempts` (1..16) is enforced by the callers (retry.go:70), not here. `journal.MaxAttempts` is 16 (cmd/source/internal/journal/journal.go:55) and retry.go:70 checks both. Is having two limits of the same value intended?
9. Issuers are compared as exact strings with no normalisation; the form allows only `[a-z][a-z0-9-]{0,31}`. Does the appliance file use the same rule for trusted ids, so that equal ids are equal in both places?
10. The example file `config/source.example.yaml` is JSON with a `.yaml` name and `TestExampleFile` reads it. Is that intended, and does the example allow `promotable: true` for LOW by default (it does: config/source.example.yaml, LOW `promotable: true`)?
11. D-13 is open and the policy says "synthetic-test". What stops a SOURCE in a production environment using this file form? The doc comment says it must not (policy.go:8-9); is there a code check?
