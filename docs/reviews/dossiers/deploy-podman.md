# Review dossier: deploy/podman (appliance script and demotool)

**This is NOT a review.** It is a map for a human cryptographic reviewer. It
states what the code does, where it touches keys, certificates and untrusted
input, and what the tests do and do not cover. It says nothing about whether
anything is secure, and it decides nothing.

Source: origin/main at 9c57a4e. Paths are relative to the repository root.
Line numbers are those of that commit (9c57a4e). On a later main, appliance.py
is longer (T-263 changed it) and its line numbers here no longer hold.
KEYS-AND-CONFIG.md and README.md also gained text after the lines cited here;
the Go files, demo.py, the Containerfile and test_appliance.py did
not change. Everything is for synthetic data only
(appliance.py:18, 818).

Files in the package:

| File | Lines |
| --- | --- |
| deploy/podman/appliance.py | 852 |
| deploy/podman/demotool/main.go | 379 |
| deploy/podman/demo.py | 1061 |
| deploy/podman/Containerfile | 84 |
| deploy/podman/KEYS-AND-CONFIG.md, README.md | 170, 301 |
| deploy/podman/tests/test_appliance.py | 1793 |
| deploy/podman/demotool/main_test.go, quality_test.go | 266, 33 |
| deploy/podman/definition_test.go | 22 |

## 1. What it does

**appliance.py** is the one definition of what each container is given: image,
network, mounts, arguments (appliance.py:1-22).

- `build` builds images with `--network=none` and records each image ID in
  `images.json` (appliance.py:544-576). Containers run by ID, not by tag.
- `init` makes two internal podman networks, then a synthetic configuration
  with new keys and certificates, then the data directories (appliance.py:694-745).
  - `transferctl dev init` makes the signing seeds, appliance files and, when
    the opener image is recorded, recipient keys (appliance.py:721-722). That
    code is outside this package.
  - `certificates` runs an openssl script in a no-network container
    (appliance.py:628-671).
  - `distribute` copies each file to each role's own directory, mode 0600
    (appliance.py:685-691, 473-479).
- `run`, `control`, `source`, `export`, `open` build a `podman run` command and
  `execvp` it (appliance.py:406-432, 811-833).
- `render-systemd` fills unit templates (appliance.py:765-778).

**demotool** (a Go program in the `demotool` image, Containerfile:68-71; "No
service of the appliance runs it", main.go:2-3) has four commands (main.go:5-9):

- `provenance` verifies a signed authorization under CONTROL's own
  authorization-signing key from the appliance file and prints the five Ws
  (main.go:178-193).
- `read-label` redraws the label with `printer.Render`, decodes the QR symbol
  from a PNG with gozxing, and writes the bytes only if they equal the signed
  authorization (main.go:199-236).
- `receipts` fetches `/v1/receipts` from a drop over mTLS through
  `mtls.NewClient` and prints them "as served, unverified" (main.go:268-332).
- `reach` opens and closes one TCP connection (main.go:341-355).

**demo.py** drives the whole appliance in containers. It has the key-handling
checks in section 2, and it uses `secrets.token_hex(4)` only for the demo's name
(demo.py:1027).

## 2. Where it handles keys, certificates, nonces, signatures, untrusted input

**Nonces:** none in this package. I found no nonce, IV or counter made, read or
checked in appliance.py, demo.py or main.go. `secrets.token_hex` (demo.py:1027) is a name suffix.

### 2.1 Key and certificate generation (appliance.py)

- Certificate script: appliance.py:628-653.
  - Every key is `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256
    -nodes -sha256` (633). `-nodes` means unencrypted keys.
  - Validity is `CERTIFICATE_DAYS = 30` for the CA and every leaf (47, 636, 644).
  - CA: `CN=synthetic development CA`, `basicConstraints=critical,CA:TRUE,pathlen:0`,
    `keyUsage=critical,keyCertSign` (636-639).
  - Leaves: signed with `-CA ca.pem -CAkey /tmp/ca.key`, `CA:FALSE`,
    `keyUsage=critical,digitalSignature`, EKU `serverAuth` (two drops) or
    `clientAuth` (five clients) (642-652; CLIENTS at 175).
  - Drop certificates carry `subjectAltName=IP:<drop address>,DNS:<name>`
    (651; names at 63). The IP goes through `ipaddress.IPv4Address(...)` before
    it enters the shell text (650).
  - The script sets no serial, no `-CAcreateserial`, no key identifier
    extensions, no CRL or OCSP. It does not say what serial openssl then uses.
  - `umask 077` (635).
- CA private key: written to `/tmp/ca.key` in the container's `--tmpfs /tmp`
  (639, 644, 670); the script text writes no CA key to the `/out` mount
  (no real run is checked here, see 4.2). Claim in the docstring: gone when
  the container exits (630-632).
- Certificate container: `--network=none`, `--read-only`, `--cap-drop=all`,
  `no-new-privileges`, `--userns=keep-id`, user 65532 (665-671). Image is the
  pinned golang base read from the Containerfile (656-661; Containerfile:11).
  The leaf keys and certificates land in `.provision/tls` through
  `--volume {directory}:/out:z` (671).
- Seeds and recipient keys: made by `transferctl dev init --out
  /provision/deployment` (721-722), outside this package.
- Recipient keys are moved out of the provisioning tree with `os.rename`
  (728-732). `IDENTITIES` is at 103. Its section is cited as ACCEPTANCE 13.5,
  provisional, D-19 open (98-99).
- The provisioning directory, which holds every key, is removed with
  `shutil.rmtree` (734) before the appliance is called made. KEYS-AND-CONFIG.md
  says "It is deleted, not wiped".
- On any failure `init` removes config, data, `.provision` and `recipients`,
  and the networks (739-744), with `ignore_errors=True`.

### 2.2 Distribution of secrets to roles

- The `CONFIG` table (110-173) names which seed and TLS key each role gets.
  - Seeds: `control-issue` (117), `source-send` (131), `drop-high` (150),
    `drop-low` (157), `promotion` (163).
  - TLS keys: `control-sync` `client.key` (123), `gateway-*` `client.key`
    (141, 146), `drop-*` `tls.key` (151, 158), `promotion` `client.key` (165),
    `management-low` `client.key` (171).
  - `control-sync` is given `management-high.pem` and `management-high.key` as
    `client.pem` and `client.key` (123). `drop-high` is given only
    `management-high.pem`, as `management.pem` (152).
  - A header says "No service uses" `management-low`, and that it exists
    because LOW-DROP wants a management identity (167-168).
- `write_new` uses `O_CREAT|O_EXCL` and mode 0600 and `fsync` (473-479). Files
  are copied with `read_bytes` (691). Directories are mode 0700 (687-689).
- `check_configuration` runs `transferctl config check` on each role's appliance
  file, seed and policy (748-759). The container is given only those files
  (759, `config_files` 239-242).
- `config_mount` mounts a whole role directory read-only (235-236). `export`
  and `opener` mount single files (380, 395-398).
- Opener: the one container of `open` that is given a recipient key, for its own
  side only, read-only, no network (384-399). Also given both appliance files
  (395-396). It is not the only container that touches one: the `transferctl dev
  init` container is given the whole provisioning directory read-write (721)
  and the recipient keys are moved out of `.provision/deployment/recipients`
  afterwards (731), so that container is where they are made. The comment at
  98-101 does not mention it.
- `export`: appliance file alone, no seed, no key (370-381).

### 2.3 Untrusted input: appliance.py

- `read_json` of `appliance.json` and `images.json`: reads 65536 bytes, duplicate
  member names refused, `ValueError`/`RecursionError` caught (458-470).
  - If the file is longer than 65536 bytes it is read truncated, not refused
    (467). The result then fails to parse.
- `parse_images`: requires the keys to be a superset of `IMAGES` and subset of
  `IMAGES + DEMO_IMAGES`, and every value to match `sha256:[0-9a-f]{64}`
  (482-486).
- `parse_network`: IPv4 only, `is_private`, prefix at most /27 (489-498). The
  drop address is the network address + 10 (498).
- `parse_name`, `NAME` regex (181, 501-504). `EXPORT_NAME`, `TRANSFER_ID`
  (183-184), `export_name` (362-367), `opener` (389-390).
- `SAFE_PATH` (188, 228-232): the path is `resolve()`d first, so symlinks are
  followed before the character check.
- `check_layout` (435-455): `lstat` for each directory, refuses missing, not a
  directory, or the same (dev, inode) twice. The docstring says it judges the
  moment of the look only (439). `run` calls it before it starts podman (829).
- `podman_argv` (406-432): `--read-only`, `--cap-drop=all`,
  `no-new-privileges`, `--pids-limit=256`, `--userns=keep-id`, user 65532, the
  volumes `ro,z` or `z`. `control` arguments (`*rest`) from the person are
  appended after the fixed ones (343, 358). The docstring says "the programs
  refuse a flag that is given twice" (310-311). That refusal is in other code.
- `inspect_network` (586-599) checks the label and `internal`.
- `render_units` replaces `@APPLIANCE@`, `@ROOT@`, `@NAME@` (773-777) and
  refuses leftover placeholders.

### 2.4 Untrusted input and verification: demotool (main.go)

- `parseFlags` (116-133): each name once, non-empty value, no extras.
- `readFile` (358-379): regular file only, at most `maxInput = 4 MiB`
  (`io.LimitReader` plus 1, then refuses more).
- Signature verification: `issuers` (137-168) parses the appliance file with
  `appliance.Parse`, requires `Role == appliance.Control`, takes only entries
  with `Purpose == AuthorizationSigning`, builds `crypto.NewVerifyKey`, and
  makes a `wire.NewKeySet` under CONTROL's own `ApplianceID`. Then
  `authorization.VerifyRecord(envelope, keys)` (187). The verification itself is
  in `internal/authorization`, not here.
- `readLabel` (199-236): redraws with `printer.Render(envelope, keys)` (212) and
  takes the symbol area from that drawing (216). Decodes through
  `authorization.DecodeLabel` (220). Compares `bytes.Equal(decoded, envelope)`
  (224). Writes `--out` with `O_EXCL`, mode 0600 (227).
- `symbolText` (238-266): `png.DecodeConfig` first, refuses larger than 4096x4096
  (244), then `png.Decode`, then crops to the area and calls the gozxing QR
  reader with `PURE_BARCODE` (260-261). Third-party code (`makiuchi-d/gozxing`)
  handles untrusted image bytes.
- `receipts` (268-314): reads four PEM files (278-291) and builds
  `mtls.NewClient(url, drop, files)` (292). What that client checks is in
  `internal/crypto/mtls`, which was not read for this dossier. Timeout 30 s (58, 296). Answer
  capped at 4 MiB (306, 310). Status must be 200.
- `parseReceipts` (321-332): JSON with a non-nil list, each entry strict base64
  (`StdEncoding.Strict()`). No receipt signature is checked. The output is
  "unverified" (main.go:14-15).
- `reach` (341-355): `netip.ParseAddrPort`, so an address and not a name.
  Timeout 5 s.

### 2.5 demo.py checks on keys

- `keys_stay_put` (demo.py:560-592 and on): each identity file is mode 0600
  (567); length is exactly 74 bytes (569); `recipients/` is 0700 (570); no spec
  of a service, an operator command or `export` mounts a path under
  `recipients/` (571-577); the `open` spec does, with `network == ""`
  (578-582); every file under the root other than `recipients/` is read and
  searched for the key bytes (583-592). Symlinks are skipped (588). The specs
  checked do not include the `demotool` ones built in demo.py, or the
  `transferctl` and certificate containers of `init`.
- The check is a substring search for the two keys' bytes. It does not look
  for derived or re-encoded forms of a key.
- `served` (481-491): uses `base64.b64decode(text, validate=True)`. The
  receipts are then verified by `transferctl receipt verify` (493-497).

## 3. Invariants the code relies on

Each is as stated in the code or its comments. None is shown here to hold.

1. A key is in one role's directory only (KEYS-AND-CONFIG.md; test at
   tests/test_appliance.py:421, 537). On one host, whoever can read `$ROOT`
   holds both recipient keys (KEYS-AND-CONFIG.md, lines 53-54, "holds both
   keys"). Whether such a reader also gets the seeds and TLS keys is a
   separate point (section 2.2).
2. The CA key exists only in a memory file system and nothing more can be
   issued afterwards (the docstring's claim, appliance.py:630-632; not tested).
3. The provisioning directory is gone before `appliance.json` is written, so
   an appliance without it is "made" (734-738). Removal is delete, not wipe.
4. `init` overwrites nothing (the statement is at 696-697, the check at 704-706). Note this is a check, then a
   later create, not atomic.
5. The `build` docstring says containers run by image ID, not by tag (555-556). No test starts a container.
6. After `init`, only the opener is given a recipient key, and it has no
   network (384-399). During `init` the `transferctl dev init` container has
   them in its provisioning mount (721, 731).
7. The drop's address in `parse_network` (498) must be the one the certificates
   name (651, 723). Both come from the same `networks` dict (723).
8. Leaf certificates are valid for 30 days from `init`. Nothing in this package
   renews or checks expiry. There is no CRL.
9. The demotool `receipts` output is unverified, and its caller must verify
   (demo.py:493-497).
10. The two-network layout: networks are created with `--internal`,
    `--disable-dns` (580). `inspect_network` checks the label and `internal`
    (586-599). No test uses real podman.
11. The file mode 0600 and a keep-id user mapping decide who can read a key
    on the host (473, 665-669). The host user is the one owner of all of them.
12. The Containerfile pins the base image by digest (11, 29). Modules come from
    a read-only mount, verified with `go mod verify` (Containerfile:22; the mount is appliance.py:549).

## 4. What the tests cover and do not

Test files: tests/test_appliance.py (run by `definition_test.go:13-14` with
`python3 -I -B -m unittest`, and it requires "OK" and not "Ran 0 tests",
lines 19-20), and the Go tests in demotool.

### 4.1 Covered

- Certificate script, exact text of every command and argument:
  `test_certificate_script` (455), `test_what_each_certificate_may_do` (468).
  This includes that a shell-breaking IP raises `ValueError` (464-465).
- The certificate container's exact arguments: `test_the_certificate_container` (496).
- Each secret goes to one role (421); gateways hold no signing key (432);
  `distribute` (436); who sees each secret (537); the check is given only
  what it reads (558).
- With podman replaced by a mock: failed `init` leaves no keys and no network
  (788); the made appliance keeps no provisioning directory (814); `init` overwrites nothing (773); recipient
  keys kept apart or not kept (1544, 1557, 1561).
- Opener and export mounts (1422-1480); `keys_stay_put` (1592), a key in
  another file is found (1595), a loose mode is refused (1604).
- Bad records, images, networks, paths (736-885); layout (891-975); image
  definitions (978-1010); units (1012-1090).
- demotool Go tests: provenance shows the five Ws (138); read-label writes the
  signed bytes (156); an altered authorization, another CONTROL's key, a
  non-CONTROL appliance file are refused with no output (171-198); another
  authorization's label is refused (200); usage (212); missing or oversized
  file (236); `parseReceipts` table (246); receipts fault before any
  connection when files are missing or not PEM (quality_test.go:11-33).
- The one fuzz test in the package: `FuzzParseReceipts` (main_test.go:258-266).
  Its only assertion is that an accepted body has a non-nil list.

### 4.2 Not covered, or not shown by anything in this package

- No test starts a container. `definition_test.go:2` says so. Whether the
  certificate script actually produces valid certificates, with what serial
  and what extensions, is not tested here. Only the script's text is.
  The demonstration (demo.py) does run containers, but not under the gate or
  CI (docs/requests/T-120.md section 9: "The gate and CI still start no
  container"; one baseline run on one host).
- No test checks that the CA key is absent from the host (the mocked run never
  writes one), or what a real `shutil.rmtree` leaves of real keys. The tests
  with a mocked podman do check that `.provision` is gone before the
  configuration check and at the end (814-858), and that `distribute` makes
  files 0600 and directories 0700 of placeholder text (448-451). The effect
  of the keep-id mapping on host ownership of real keys is not asserted.
- No fuzz test for `read_json`, `parse_images`, `parse_network`, `load`,
  `safe_path`, `check_layout`, `export_name`, or the demotool functions
  `parseFlags`, `issuers`, `symbolText`, `readFile`, `reach`. They are
  unexported, and AGENTS.md ("Every exported function that parses untrusted
  input has a fuzz test") names exported functions. Whether that covers them
  is for the reviewer.
- `symbolText` with a hostile PNG or hostile QR: only a non-picture and a
  different authorization's picture are tested (main_test.go:200-210). The
  4096 limit and the area check are not tested directly.
- `receipts` end to end (mTLS handshake, pinning, response handling) is not
  tested in this package. The tests stop before any connection (quality_test.go).
  The tests of `internal/crypto/mtls` are outside this package.
- The `read_json` truncation at 65536 bytes (467) has no test that I found.
- The TOCTOU between `check_layout` (829) and the `execvp` (833) is stated in
  the docstring (439) and is not tested.
- `keys_stay_put` finds the key bytes verbatim only.
- Cryptographic correctness of seeds and recipient keys is not tested here;
  `transferctl dev init` is outside the package. `len(keys[side]) == 74` is a
  length check (demo.py:569).

## 5. Provisional and open decisions this rests on

From docs/DECISIONS.md:

- **D-19** Key provisioning and rotation, Provisional. The code says "D-19
  open" (appliance.py:99; KEYS-AND-CONFIG.md). The decision text says X25519
  is what the code does; hybrid post-quantum age recipients (ML-KEM-768 with
  X25519, age v1.4.0) are the chosen direction and "nothing on main uses them
  yet"; "the production scheme is not designed". Request: docs/requests/D-19.md
  (as at 9c57a4e).
- **D-13** Handling policies, Open (the printed label's provenance; label
  contract is plaintext for synthetic data).
- **D-14** Release authority (SOURCE's local policy), Provisional. Policy file
  is copied to `source-send` and `source-retry` (CONFIG entries `source-send` and `source-retry`, 129-137).
- **D-16** LOW-to-HIGH encryption compatibility, Provisional. The demo opens a
  LOW package at HIGH with "PROMOTED" ingest (demo.py:550).
- **D-18** CONTROL may not view HIGH content, Provisional. The opener is the
  container given the recipient key (384-388).
- **D-26** Retention, deletion, backup, Open ("Development keeps nothing
  beyond a run"). The `init` deletion is `rmtree`, not wipe.
- **D-33** Separating CONTROL's networked sync from records, Decided (the
  inbox mounts, appliance.py:294-304, 329-338).
- **D-39** Whether tests fail on a secret in output, Provisional (relevant to
  the stderr printed on failure: appliance.py:533, 681).
- **D-15**, **D-40**, **D-01**, **D-02**: physical or CDS context. Not
  touched by this package's key code.

Other provisional marks in the code: the certificate choices are marked
"PROVISIONAL, a cryptographic choice: docs/requests/T-120.md" (appliance.py:629-630).
`IMPORT_MEMORY` is provisional (52-54). ACCEPTANCE 13.5 (the identity file's
form) is provisional. docs/requests/T-120.md section 9 lists five open
questions about keys: host account for each role, `podman secret`, a restart or
live reload, who holds an issuing authority, and rotation of seeds and
recipient keys. KEYS-AND-CONFIG.md describes "a shape to build toward"
(about 90 days validity, two pinned certificates, offline issuing authority)
that this code does not implement: the code makes a 30 day, single, throwaway CA.

## 6. Questions the reviewer should ask

Certificates and TLS:

1. P-256 with SHA-256 and a throwaway CA with `pathlen:0`: is that acceptable
   as a development profile? Does anything stop a leaf made here being used
   outside development?
2. What serial number does `openssl req -x509 -CA ... -CAkey` give each
   certificate in the image's openssl version? Are serials unique across
   certificates of one CA? (The script sets none; the openssl 3.5.5 run in the next
   item gave a random one.)
3. The script asks for no AKI, SKI or name constraints. (On this dossier's host,
   `openssl` 3.5.5, the same options made a leaf with SKI, AKI and a random
   160-bit serial. The image's `openssl` is another version and was not run.)
   Do the
   pinning code in `internal/crypto/mtls` and the programs that take
   `--server-cert` rely on any of these?
4. The same CA signs both drops, the gateways, the promotion client and the
   management clients (one `ca.pem`, CONFIG 121-166). Is a client of one role
   able to present itself as another? The drops pin certificates with
   `--gateway-cert`, `--management-cert`, `--promotion-cert` (appliance.py:277-280).
   Does a pin alone decide that?
5. 30 days validity with no renewal or check here: what happens in a program
   at expiry, and is there a test of it?
6. The CA key is `/tmp/ca.key` on a `--tmpfs` with mode 1777 (670). Does
   anything else in the container, or anything after it, see it? Does podman's
   tmpfs vanish on container exit with no residue on the host?
7. The `-days` and `-subj` and `names` text goes into a shell script via
   f-strings (636, 644-647). Only the IP is parsed (650); `name` comes from
   fixed lists (CLIENTS, DROP_NAMES). Is that enough, or should the reviewer
   want the script built without a shell?

Keys and seeds:

8. `transferctl dev init` makes the seeds and recipient keys. Where does its
   randomness come from, and is it reviewed? (Out of this package.)
9. Seeds are "raw Ed25519" files (KEYS-AND-CONFIG.md). Are they ever written
   with a mode wider than 0600 inside `transferctl`? `distribute` copies with
   mode 0600 (691).
10. `shutil.rmtree` of `.provision` is not a wipe. Is deletion acceptable here,
    and what remains on a copy-on-write or journalling file system?
11. A recipient key is a file of 74 bytes (demo.py:569), unencrypted, with
    the whole `$ROOT` readable by one host user. Does the review accept that
    only for synthetic data? What is the form of the key after D-19 (the label
    and the identity file differ for hybrid recipients)?
12. The same copy of `drop-*.pem` goes to `gateway-*`, `promotion` and
    `control-sync` as `drop.pem` (CONFIG 122-165) while the private key goes
    to the drop alone. Is that the intended pin?
13. The opener is given both the drop's appliance file and CONTROL's appliance
    file (395-396), plus the identity (397). Is `control.appliance` the
    verification key set it must have, and no private material?

Untrusted input:

14. `read_json` reads 65536 bytes and ignores the rest (467), then parses.
    Should a longer file be refused instead of truncated?
15. `safe_path` resolves symlinks before it checks characters (229). Can a
    path that is later re-resolved by podman differ (volume strings at 431)?
16. `check_layout` judges "the moment of the look only" (439). What stops a
    swap between the look (829) and the `execvp` (833)?
17. The person's `*rest` arguments are appended to `control` and `source`
    commands (343, 358). Can a flag there override a fixed flag? The code
    says the programs refuse a repeated flag (310-311). Is that true, and
    where is it tested? `test_operator_commands` (259-280) counts each fixed flag
    once for arguments that do not repeat it; no test in this package passes a
    repeated flag.
18. `symbolText` passes a PNG of up to 4096x4096 (about 16 million pixels) to
    `png.Decode` and gozxing (244-261). Memory bound in the demotool container?
    `appliance.py` does not run `demotool`: demo.py builds its `Spec`s
    (demo.py:401-405, 485-489, 619, 678) and none sets `memory`, so none gets
    a `--memory` option (`Spec.memory` and appliance.py:421-422).
19. `receipts` prints entries "as served, unverified". Is every consumer
    required to verify them? In demo.py the verification is
    `transferctl receipt verify` (493-497).
20. Fuzzing: should `parseFlags`, `issuers`, `symbolText` and the Python
    parsers have fuzz tests, or does AGENTS.md's wording (exported functions)
    leave them out on purpose?

Process:

21. The only evidence that the generated certificates and keys work as
    described is a run of demo.py on one host (docs/requests/T-120.md
    section 9). Does the reviewer want the run repeated, and on what host?
