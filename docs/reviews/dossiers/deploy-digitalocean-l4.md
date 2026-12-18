# Review dossier: deploy/digitalocean/l4

**This is NOT a review.** It is a list of facts with file:line, made to help a
human cryptographic reviewer. It does not say that anything is secure or
insecure. Nothing in it was decided, tested live or changed.

- Source: origin/main at 9c57a4e0a89a76e191ebc2e338a25860a419e478 (read in a scratch worktree). Every file:line below is for that commit. The files under `deploy/digitalocean/` and the cited docs are byte-identical on origin/main at ea7ede5; `deploy/podman/appliance.py` is not (changed by T-263), so its line numbers are for 9c57a4e only and are 14 to 314 lines higher on ea7ede5 (for example `certificates()` is at `appliance.py:851`, `CONFIG` at `appliance.py:140-203` and `check_configuration` at `appliance.py:1062` there).
- Files (all under `deploy/digitalocean/l4/`): `probe.py` (237), `suite.py` (486), `node.py` (409), `provision.sh` (58).
- Tests: `deploy/digitalocean/tests/test_l4_probe.py`, `test_l4_suite.py`, `test_l4_node.py`, `test_l4_script.py`.
- Everything here is synthetic data only; `suite.py:21-24` and `docs/requests/T-130.md` mark the probes and expectations PROVISIONAL. The opening paragraph of `docs/requests/T-130.md` (lines 3-8) says "Approving this design is not approving the code: section 3 needs a person's review", and its section 1 says that the done line is unmet until a person makes a live run, that no cloud provider was contacted, and that the command has run only against stand-ins.
- Paths are relative to `deploy/digitalocean/l4/` unless a directory is shown. `appliance.py` means `deploy/podman/appliance.py`.

## 1. What it does

- `provision.sh` runs as root over SSH on each of three hosts (bench, high-drop, low-drop). It waits for cloud-init (`:28-32`), installs podman and helpers (`:36-37`), on drop hosts makes user `stp` and copies root's `authorized_keys` to it (`:39-42`), sets `net.ipv4.ip_unprivileged_port_start=443` (`:44-45`), enables linger (`:47`), and refuses podman older than 5 (`:50-54`).
- `suite.py` (started by `l4.sh`, which is outside this package) takes RUN_DIR, a repository and a full commit id (`:455-460`). It:
  - archives exactly that commit with `git archive` (`:310-324`) and refuses if HEAD differs (`:318-320`);
  - provisions each host and untars the tree (`:326-332`);
  - builds images on the bench (`:334-336`);
  - runs `node.py init` on the bench to make synthetic keys and certificates (`:338-339`);
  - pipes each drop's images and its private config from the bench to the drop host through the operator machine's memory (`:344-349`);
  - runs `node.py forget` on the bench to delete the drop roles' files (`:351`);
  - sends one HIGH and one LOW transfer until CONTROL's `status` shows both RECONCILED (`:355-408`; the suite's own message at `:407` calls them "signed HIGH receipts", but the suite checks no signature);
  - runs HTTP probes with six identities against HIGH-DROP and four TCP reach probes (`:436-452`).
- `node.py` is each host's side, run as an unprivileged user (`node.py:1-26`). It makes keys (`init`), exports and imports a drop host's files as a tar stream (`export`, `import`), starts containers using `deploy/podman/appliance.py`'s definition with the host network and port 443 (`:83-91`, `:262-297`), and runs `put`, `carry` and `wait`.
- `probe.py` is a TLS 1.3 client (Python `ssl`, `probe.py:41`, `:32`; the OpenSSL is the host's) that asks HIGH-DROP for listed method/target pairs and prints observations as one JSON line. It judges nothing (`probe.py:2`); `suite.py:160-181` judges. It also has a `tcp` mode (`probe.py:185-194`).
- The suite never marks AT-20 or AT-21 as passing (`suite.py:52-53`, `:469-482`).

## 2. Where keys, nonces, signatures and untrusted input are handled (file:line)

No nonce is generated or used in this package (grep for `nonce`, `random` and `secrets.` finds nothing). All key, certificate and signature generation is delegated: to `transferctl dev init` and to `appliance.py`'s `certificate_script`. This package moves those results and checks file names and sizes of them (`node.py:117-128`, `:194-214`).

### 2.1 Key and certificate creation (delegated)

- `node.py:156-158` runs `transferctl dev init --out /provision/deployment` in a container. This makes the Ed25519 seeds and recipient keys (per T-130 section 3 item 3).
- `node.py:159` calls `appliance.py:664` `certificates()`, which runs `appliance.py:628-653`: OpenSSL ECDSA P-256, SHA-256, one CA (`pathlen:0`, CA key kept in `/tmp` of a no-network container), server leaves with `IP:<address>,DNS:<synthetic name>`, client leaves, lifetime `CERTIFICATE_DAYS`, which is 30 (`appliance.py:47`). Private keys are unencrypted PEM, `umask 077`.
- `node.py:160` calls `appliance.py:685` `distribute()`, which copies each role its files (`appliance.py:110-173` `CONFIG`).
- `node.py:162` `shutil.rmtree(provision)`: the provisioning directory that holds every key is deleted, not wiped. `definition.check_configuration` (`appliance.py:748`, which has `transferctl` read each role's appliance file and seed) runs in `init` on the bench (`node.py:163`) and not in `import_`. On a failure `node.py:165-168` removes the parts with `ignore_errors=True`.
- `node.py:72-80` `address()` accepts IPv4 and rejects unspecified, loopback, multicast and link-local. It does not reject private, reserved or broadcast ranges. These addresses go into the certificates' `IP:` SANs.

### 2.2 Private keys in transit and at rest

- `node.py:176-191` `export` writes a tar stream of a drop host's files, including `drop-*/tls.key`, `signing.seed`, and (for low-drop) `promotion/client.key` and `promotion/signing.seed`; mode set to `0o600`.
- `suite.py:348-349` pipes it bench to drop host through `Hosts.pipe` (`suite.py:246-264`): two `ssh` processes joined by a pipe, "written to no file here" (`:247`), but the data passes through the operator machine's process memory and the pipe.
- `node.py:217-240` `import_` writes the files with `appliance.write_new` (O_EXCL, mode `0o600`, `appliance.py:473-479`).
- `node.py:243-252` `forget` deletes other hosts' role directories on the bench with `rmtree`. The bench afterwards holds `control-issue/signing.seed`, `source-send/signing.seed`, `gateway-*/client.key`, `control-sync/client.key` (HIGH management credential) and `management-low/client.key` (`node.py:52-57`, `appliance.py:110-173`). T-130 section 3 item 4 states this.
- `node.py:117-128` `check_roles` compares directory listings only (names). It does not check modes, owners or contents.

### 2.3 Untrusted input: the export stream

- `node.py:194-214` `read_export`: opens with `tarfile.open(mode="r|")`, accepts only member names in a fixed set (`host_files`, `:171-173`), once each, regular files only, size at most `FILE_LIMIT` 65536 (`:204`), reads at most `FILE_LIMIT+1` bytes and compares with the declared size (`:206-208`), and requires every file present (`:212`). Nothing is written until all are judged (`:224`). The member's mode, owner and link target are not looked at (non-regular members are refused at `:204`).
- `node.py:226-232` parses `cloud.json` and `images.json` with plain `json.loads`. The duplicate-key guard that `appliance.read_json` has (`appliance.py:458-470`) is not used here. The raw bytes that were parsed are what is written (`:237-238`); `load()` later reads them with `read_json` (`:110-114`).
- `node.py:98-107` `parse_record`: exact keys, `version == 1`, host in ROLES, both drop addresses through `address()`, the two addresses must differ. `node.py:230` requires the record's host to equal the importing host.
- Nothing authenticates the export beyond SSH to a host key pinned for the run (below). There is no signature or MAC on the tar.

### 2.4 Untrusted input: the probe

- `probe.py:170-182` `parse_requests`: stdin read to 65536 bytes (`:224`), JSON list of 1 to 100 pairs, method in a fixed list (`:59`), target 1 to 200 characters with code 33 to 126, so no space, control character or DEL. A request line is then built by f-string (`:156-157`); the target is the only free text from stdin. `args.address` and `args.port` also go into the `Host:` header there and are not validated by `probe.py` (`:203-204`); `suite.py` passes an `ipaddress`-parsed address (`suite.py:217`, `:416`).
- `probe.py:134-167` `ask`: one TCP connection per request (`:136`), TLS wrap (`:141`), then HTTP. Response read is `answer.read(BODY_LIMIT + 1)` with `BODY_LIMIT` 4 MiB (`:56`, `:162`, `:165-166`). Status line and headers are parsed by `http.client` (`:160-161`); an `HTTPException` becomes `error` (`:163-164`).
- `probe.py:119-131` `parse_answer`: `json.loads` of the body; keeps `code` (first 64 chars) only if the object has exactly the key `code` (`:124-125`), and a count of `receipts` only if the object has exactly that key (`:126-127`). The SHA-256 of the whole body is recorded (`:131`). `ValueError` and `RecursionError` are caught (`:128`). `UnicodeDecodeError` is a `ValueError` subclass.
- `probe.py:63` `detail` is truncated to 300 characters.

### 2.5 TLS verification in the probe

- `probe.py:67-76` `context()`: `PROTOCOL_TLS_CLIENT` (`:68`), min and max TLS 1.3 (`:69`), `CERT_REQUIRED` (`:70`), `check_hostname` True (`:71`), CA from the file given (`:72`), ALPN `http/1.1` (`:73`), optional client chain loaded with `load_cert_chain(cert, key)` (`:75`).
- `probe.py:141` passes `server_hostname=args.address` (an IP). Whether Python then matches it against `IP:` SANs was not tested here; it is the library's behaviour.
- `probe.py:79-89` `untrusted()`: the peer certificate in DER equals the pinned one byte for byte (`:81`); the DNS SANs include the expected drop name (`:83-84`); no DNS SAN names the other drop (`:86-88`, case-insensitive, trailing dot stripped).
- `probe.py:226-227` the pinned certificate is read from a PEM file (first 65536 bytes) and converted with `ssl.PEM_cert_to_DER_cert`.
- `probe.py:142-147`: `SSLCertVerificationError` gives `server-untrusted`; any other handshake `OSError` gives `error` (the comment at `:145-146` says why), not a refusal.
- `probe.py:98-114` `await_refusal` (when `--expect-refusal`, `:152-155`): waits up to `--wait` (default `REFUSAL_WAIT` 10 s, `:58`, `:205`) with a non-blocking `recv(1)`. An exception from `recv` is classified by `failure()` (`:92-95`, called at `:112-113`): only the six OpenSSL reasons in `CERTIFICATE_ALERTS` (`:48-55`) become `tls-refused`. Silence returns None (`:110`) and the request is sent (`:156-159`). Data before a request or a close without an alert returns `error` directly (`:114`). `failure()` is also applied to an error after the request was sent (`:163-164`), so a certificate alert that arrives then would also be `tls-refused`, in a run with or without `--expect-refusal`.
- Client key files are read by `load_cert_chain` with no password argument (`:75`).

### 2.6 SSH and shell command construction (suite)

- `suite.py:221-231` `Hosts.argv`: `-F /dev/null`, `IdentitiesOnly`, `BatchMode`, `ForwardAgent=no`, `StrictHostKeyChecking=yes`, `UserKnownHostsFile` in the run dir, `GlobalKnownHostsFile=/dev/null`, `HostKeyAlgorithms=ssh-ed25519`, `UpdateHostKeys=no`. User must be `root` or the node's fixed user (`:222-223`). The key is `RUN_DIR/id_ed25519`; where the run's host keys come from is in `l4.sh`, outside this package.
- `suite.py:215-218` host addresses are parsed with `ipaddress.IPv4Address` from `RUN_DIR/<node>_ip`; duplicates refused.
- `suite.py:298-300` `node_command`: arguments quoted with `shlex.quote`. `suite.py:342` image names must match `sha256:[0-9a-f]{64}` before they are put into `podman save {image}` (`:346`, not quoted, but constrained by the regex).
- `suite.py:412-423` `probe_command`: paths are built from table entries (`IDENTITIES`, `:78-88`) and an `ipaddress`-validated address; not quoted with `shlex`. `$HOME` is expanded by the remote shell inside double quotes.
- `suite.py:283`, `:290`, `:457` the commit id must be 40 hex characters. `suite.py:327-328` the `provision.sh` that is sent comes from the operator's working tree (`HERE / "provision.sh"`), not from the archived commit.
- `suite.py:331` the script goes to root's `bash -s` on stdin; `provision.sh:58` runs `main` with stdin from /dev/null, and `provision.sh:10-11` says why: so that no program started there consumes the rest of the script.

### 2.7 Output of remote programs

- `suite.py:267-277` `one_line`: output must be exactly one line holding a JSON object; else `Unexpected`.
- `suite.py:371-373` the transfer id from CONTROL must match a UUIDv7-shaped regex (`UUID`, `suite.py:48`); `node.py:69` `UUID` used by `wait` is not version-restricted.
- `suite.py:384-406` the suite compares transfer ids, routes, collection and outcome of what the programs print against expected values. It checks no signature. Whether CONTROL's `sync` and `import` check receipt signatures was not read for this dossier; D-33 says an offline import verifies receipts. The suite relies on their printed result and `status` output.
- `suite.py:188-202` the positive control requires status 200 and at least a given count of receipts, and records the body digests. `suite.py:450-452` requires the same digests after the probes.

### 2.8 Files put by the run

- `node.py:300-309` `put`: path must fully match `PUT` (`:68`), data at most 65536 bytes, written to a `.tmp` with O_EXCL then renamed.
- `node.py:312-319` `carry` copies the signed authorization from CONTROL's exchange directory to SOURCE's inbox. It does not verify the authorization; `carry` contains no verification code (`node.py:312-319`). `docs/ACCEPTANCE.md:1804` says SOURCE verifies authorizations with its `authorization-signing` entries; that code was not read for this dossier.

## 3. Invariants the code relies on

Stated as the code assumes them; not verified here.

1. The deployed code is the confirmed commit: HEAD equals the 40-hex id at deploy time (`suite.py:318-320`). The provisioning script is not taken from that commit (`suite.py:328`).
2. SSH host keys for the three hosts were made ahead and are in `RUN_DIR/known_hosts`; no trust on first use (`suite.py:226-228`).
3. Each host ends holding exactly its own roles' files: no other host's key, no `.provision` directory (`node.py:117-128`, checked in `need` `:255-259`, `import_` `:240`, `forget` `:252`). Deletion is by `rmtree`, not secure erase (T-130 section 3 item 4).
4. A key is not overwritten: `refuse_existing` (`:137-140`), `write_new` O_EXCL, and import refuses when `images.json` exists (`:222-223`).
5. Expected refusals happen at TLS after the client handshake (TLS 1.3 behaviour), so the probe waits and treats only listed alerts, seen after the server passed its checks, as refusal (`probe.py:98-114`, `:142-155`).
6. The probe's pinned certificate file and CA come from the host the probe runs on, from a role directory named in the table at `suite.py:78-88` (`suite.py:414-418`); that they are the ones `node.py init` made is assumed. The probe's identities for LOW credentials use HIGH-DROP's CA and certificate from the credential holder's own config directory.
7. A timeout, reset, close or handshake alert is meant to give `error`, not `tls-refused` (`probe.py:142-147`, `:112-114`; judged `suite.py:170-171`). A certificate alert after the request counts, see section 2.5.
8. The test certificates name the drops by public IPv4 address and by `high-drop.synthetic.invalid` / `low-drop.synthetic.invalid` (`probe.py:45`, `appliance.py:651`).
9. The firewalls' behaviour (a blocked connection gets no answer, and a blocked outbound port is dropped at the source) is the premise of the TCP probes (`suite.py:142-153`). Each `no-answer` is paired with a `connected` to the same host.
10. On the drop hosts any unprivileged process can bind ports 443 and up (`provision.sh:43-45`). The host is single-purpose.
11. A container with a network uses the host's network (`node.py:83-91`); T-130 section 2 row 6 says CONTROL, SOURCE and clapet keep none; `node.py` was not checked for that.
12. HIGH management and gateway credentials and the LOW ones are held under one user on the bench (`node.py:52-57`).
13. Authorization expiry given to CONTROL is 3600 seconds (`suite.py:368`).

## 4. What tests and fuzz tests cover, and what they do not

### Facts about the tests

- Tests are Python `unittest` and run through `deploy/digitalocean/definition_test.go`, whose pattern is `test_*.py` (`definition_test.go:20`, `:43`); T-130 section 2 row 10 still says `test_l4_*.py`, and its choice 24 says every `tests/test_*.py`.
- No fuzz test exists for this package: no test in `deploy/digitalocean/tests/test_l4_*.py` mentions fuzz (grep). `AGENTS.md` asks a fuzz test for each exported function that parses untrusted input; the bullet in `AGENTS.md` is not limited to Go, but these are Python scripts and the rule says "exported" function; whether it applies is not decided here. Candidate parsers with no fuzz test: `probe.parse_requests`, `probe.parse_answer`, `node.read_export`, `node.parse_record`, `node.address`, `suite.one_line`.
- When run here: `test_l4_suite.py` (34 tests) OK, `test_l4_node.py` (16 tests) OK. `test_l4_probe.py`: 16 tests ran and 1 setUpClass error (class `Receiver`) because `go` is not installed in this environment (`go build` of `./cmd/receiver` fails at `test_l4_probe.py:75`), so the classes that use the real receiver did not run here. `test_l4_script.py` was not run.

### Covered (by test names)

These lines restate test names and line numbers. Whether a test is sufficient was not judged here.

- Probe, `test_l4_probe.py`: against the real receiver on loopback with keys from `transferctl dev init` (class `Receiver`, T-130 section 1 says so); a server with another certificate or address gets no request (`:150`, `:342`, `:349`); TLS 1.2 only is not spoken (`:335`); alerts during the handshake are not refusals (`:275`); close without alert, reset, silence (`:293-319`); only certificate alerts count (`:413-423`, `:463`); the context settings (`:429`); request and name parsing (`:441-461`); connection failures are never a refusal (`:369`).
- Suite, `test_l4_suite.py`: deploy order and where keys go (`:113`); image IDs (`:134`); each failure of seeding stops the run (`:155`); credentials used only where they live (`:216`); every LOW credential probed for both ids (`:228`); leaks and unclear answers fail (`:245`); an empty endpoint is not enough (`:269`); changed receipts fail (`:281`); firewall tables (`:295-340`); statuses and that nothing is marked passing (`:398`); pinned commit cases (`:453-487`); SSH options and users (`:497-523`); failing pipe (`:525`); `provision.sh` stdin and unknown host (`:540`, `:572`).
- Node, `test_l4_node.py`: certificates name the drops' addresses (`:54`); no overwrite (`:60`, `:189`); failure leaves no key (`:65`); each host ends with only its roles (`:88`); no drop private key stays on the bench (`:107`); `check_roles` refusals (`:116`); a changed export is refused and writes nothing (`:139`); container network and port (`:216-246`); `put`, `carry`, `wait` arguments (`:259-285`).

### Not covered, as stated in the tests' own record or visible from the code

- Per T-130 section 1: nothing that a real cloud, SSH, Debian host, podman store on two machines, port 443 or a firewall does; no live run. A hand rehearsal on one machine was not repeated after later changes, and no committed test repeats it.
- `provision.sh` was exercised only with a stand-in for `apt-get`; the package list was never resolved on Debian (T-130 section 5).
- Whether the real platform programs reject a bad signature: the suite tests use a fake of the hosts (`Fake`, `test_l4_suite.py:33`), so signature verification by CONTROL, gateways and receivers is outside these tests.
- The OpenSSL of the droplets' Python (T-130 section 1).
- `read_export` with a tar member of a type or size other than those in the existing tests: see `test_l4_node.py:139-186` for which variations exist.
- The suite does not test that the exported private keys cannot be read by another user on the drop host beyond file modes at creation; `check_roles` does not check modes.
- Probe against a server speaking HTTP responses with a malformed status line or more than 4 MiB: not found in the test names (the `Misbehaving` class lists TLS-level behaviours).
- No timing or entropy test exists. The package makes no random values itself (section 2).

## 5. Provisional or open decisions it rests on

From `docs/DECISIONS.md`:

- **D-19** (Provisional): key provisioning and rotation. Current text: development keys per run, X25519 recipients stay what the code does, hybrid ML-KEM-768 with X25519 is the chosen direction pending a task, a contract change and a person's cryptographic review; production scheme not designed. This package makes per-run development keys through `transferctl dev init` and the certificate script.
- **D-20** (Open): cloud provider and regulatory authorization; DigitalOcean for testing with synthetic data only. This package deploys to DigitalOcean droplets.
- **D-15** (Decided): cloud promotion is logical only and described so everywhere. The `low-drop` host runs promotion (`node.py:56`, `:62`).
- **D-40** (Provisional): Design 1 stays; HIGH is not sent through LOW (AGENTS.md rule 8 unchanged). The suite loops over the two routes (`suite.py:360-382`) and compares the `flow` that SOURCE prints with `route-high` or `route-low` (`suite.py:378-380`). It checks nothing else about which path a package takes.
- **D-33** (Decided): sync writes an inbox and an offline `control import` takes it in; `suite.py:396-398` follows that.
- **D-39** (Provisional): whether acceptance tests fail on secrets in output. The `Hosts.run` failure path prints the last 3000 bytes of the failing command's stdout and of its stderr (`suite.py:242-243`); `Failed` messages go to the log. It is not known from this package whether any such output holds a key.
- **D-26** (Open): retention and deletion; the text says development keeps nothing beyond a run and test environments are destroyed after each run. T-130 section 2 row 8 says the shared environment tag, the default VPC and the local log stay. Destruction is `l4.sh`, outside this package.
- Not in DECISIONS.md but stated as PROVISIONAL: `docs/requests/T-130.md` choices 1-11 (what AT-20 and AT-21 mean, where services run, image, host networking, key origin on the bench) and `docs/requests/T-120.md` (the certificate script's cryptographic choice, referenced at `appliance.py:629`). `docs/ACCEPTANCE.md` section 5 gives no contract for judging AT-20 and AT-21 (`suite.py:21-24`).

## 6. Questions for the reviewer

1. The probe takes TLS 1.3 only, one CA, a pinned certificate and a name check before it sends anything (`probe.py:67-89`). Is `server_hostname=<IP>` with `check_hostname=True` (`:71`, `:141`) enough to bind the IP SAN, given the extra pinned-DER check at `:81`? Is the DNS-name check at `:83-88` meaningful given that the DER comparison already fixes the certificate?
2. Which alerts should count as a refusal (`probe.py:48-55`)? `TLSV1_ALERT_ACCESS_DENIED` is in the list; is that appropriate? Does the 10 s silence rule (`:58`, `:98-114`) leave a window where a server that has not yet rejected is treated as having accepted?
3. Is it acceptable that probe client keys are unencrypted PEM read from the remote user's home (`probe.py:75`; `appliance.py:633` uses `-nodes`) and that keys live 30 days with no revocation (T-130 section 3 item 3)?
4. `node.py:176-191` and `suite.py:346-349`: private keys of two drop hosts cross two SSH connections and the operator's process memory. Does the run's SSH trust (host keys "made in advance", private host key in user data per T-130 section 3 item 5) give the confidentiality that this relies on? Is `rmtree` without wiping at `node.py:162` and `:251` acceptable on a provider's disk?
5. The tar from `export` has no integrity beyond SSH. `read_export` checks names, types and sizes only (`node.py:194-214`). Is that enough, and should `import_` check the key files' shapes (for example that a seed is the right length, or that a PEM key matches its certificate)? Currently nothing compares a received key with a received certificate.
6. `node.py:226-227` parses JSON without the duplicate-key guard that `appliance.read_json` uses (`appliance.py:458-470`). Which parse is relied on later: the same bytes are re-read with the guard at `node.py:110-114`. Is that gap meaningful?
7. `node.address()` (`node.py:72-80`) accepts private, reserved and broadcast IPv4 addresses into certificate SANs. Intended?
8. The bench holds the signing seeds of CONTROL (authorization) and SOURCE (manifest), both HIGH and LOW gateway credentials, and the HIGH and LOW management credentials under one user (`node.py:52-57`). Does that match what an L4 test of "every credential held on the LOW side" means (`suite.py:76-77`, `:78-88`)? The identity `management-high` is a HIGH credential used as the positive control (`suite.py:86-87`).
9. `suite.py:328` sends `provision.sh` from the operator's working tree, while all other code comes from the pinned commit (`:324`). Is that mismatch acceptable? `provision.sh:42` copies root's `authorized_keys` to the `stp` user, giving the run key access to both.
10. `suite.py:342-346` constrains image IDs by regex before an unquoted interpolation, and `suite.py:412-423` interpolates paths without `shlex.quote`. Are these inputs always from fixed tables and validated addresses, as read here?
11. The suite takes receipt and status results as printed by platform programs (`suite.py:384-406`), and does not check any signature itself. Is that the right boundary, or should the suite verify receipts independently?
12. Positive control digests (`suite.py:188-202`, `:450-452`) compare the SHA-256 of whole bodies before and after probes. Could a legitimate change in the body between the two reads (ordering, a timestamp) cause a false alarm, or could a change be missed?
13. `AGENTS.md` asks a fuzz test for each exported function that parses untrusted input. Should the parsers listed in section 4 have one, in Python, and who decides?
14. T-130 section 5 says the probes' expectations in this task's tests were changed to name `config/control-sync`, and "a reviewer should confirm that nothing was loosened." What was the earlier expectation, and does `suite.py:78-88` match it?
