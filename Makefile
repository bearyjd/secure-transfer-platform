# The gate's commands. Everything here must be deterministic and offline.
#
# Every check runs inside the pinned toolchain image (deploy/dev/Containerfile)
# with networking disabled. The host needs only make, git, python3 and podman
# (or docker). Two steps use the network, before any check runs, and both are
# verified: building the image (base pinned by digest, tools checked against
# the Go checksum database) and downloading modules listed in go.sum
# (verify-red also downloads those of the base's go.sum). unit-check and
# next-unit run no networked step: they need the image and the modules to be
# there already.
#
#   make verify                       format, vet, lint, vulnerability scan, tests,
#                                     golden vector cross-check, the Python tests
#                                     of the playbooks' scripts
#   make verify-acceptance IDS="AT-01 AT-02"
#   make verify-repeat BASE=origin/main
#   make verify-judged BASE=origin/main IDS="AT-01 AT-02"
#   make verify-red BASE=origin/main  new tests fail on base and pass on the branch
#   make verify-quality BASE=origin/main
#                                     changed lines of Go run by tests; a fuzz
#                                     target for exported functions taking input
#   make verify-mutation BASE=origin/main
#                                     edit the changed functions and require the
#                                     tests to fail; slow, not a step of the gate.
#                                     MUTATION_JOBS=<n> test runs at one time
#   make -s --no-print-directory next-unit SPEC=<unit spec> SPEC_COMMIT=<id>
#                                     the first unfinished function of the spec
#   make unit-check SPEC=<unit spec> SPEC_COMMIT=<id> UNIT=<package>:<function> [BASE=<ref>]
#                                     test that function's package with the race
#                                     detector; coverage of the changed lines
#                                     SPEC is the path of the unit spec in the
#                                     tests author's commit SPEC_COMMIT
#   make dev-shell                    a shell inside the image
#   make dev-image-refresh            rebuild the image, new vulnerability snapshot
#   make gate-selftest                every gate self-test fixture gets its verdict
#   make demo                         the milestone demonstration, with its output

REPEAT ?= 20
# The self-test time budget (provisional, docs/requests/T-004.md): seconds one
# pass over all tests under tests/acceptance, Test_AT_NN aside, may take with
# the race detector, on average over verify-repeat's passes
# (docs/ACCEPTANCE.md section 2.8). Raised from 60 to 150 (provisional): on the
# CI runner, which is about twice as slow as a developer machine, 20 passes of
# the T-041 and T-042 self-tests took 2043 s. To be lowered again once their cost
# is cut (shared builds, an explicit pids limit).
SELFTEST_PASS_SECONDS := 150

GOLANGCI_CONFIG := deploy/dev/golangci.yml
VULNDB          := file:///opt/vulndb
# The acceptance tests, by name. They are written before the code they test and
# fail until it lands, so verify and verify-repeat compile tests/acceptance but
# do not run these there; verify-acceptance runs the required ids.
ACCEPTANCE_TESTS := ^Test_AT_[0-9]+$$
# A vulnerability database snapshot fetched longer ago than this fails verify.
VULNDB_MAX_AGE_DAYS ?= 7

ifneq ($(STP_DEV_CONTAINER),1)
ifneq ($(STP_DEV_CONTAINER),)
$(error STP_DEV_CONTAINER='$(STP_DEV_CONTAINER)' is set but not to 1; unset it on the host)
endif
# ---------------------------------------------------------------- host side

ENGINE    ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null)
DEV_DIR   := deploy/dev
DEV_FILE  := $(DEV_DIR)/Containerfile
# The hash of every file in deploy/dev, names included, the image's whole
# build context. If deploy/dev cannot be read, make stops here, before any
# engine call.
DEV_INPUTS := $(shell python3 -I scripts/dev-inputs.py $(DEV_DIR))
ifneq ($(.SHELLSTATUS),0)
$(error could not hash $(DEV_DIR))
endif
ifneq ($(words $(DEV_INPUTS)),1)
$(error could not hash $(DEV_DIR): got '$(DEV_INPUTS)')
endif
DEV_TAG   := localhost/stp-dev:$(shell printf '%.16s' '$(DEV_INPUTS)')
DEV_CACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/stp-dev
# The immutable ID (sha256:<64 hex>) of the image built from DEV_INPUTS,
# written by the build. Checks run by this ID, never by the tag, so a retagged
# or replaced image is not used.
DEV_IID   := $(DEV_CACHE)/image-$(DEV_INPUTS).id
# Read the record once and validate it (scripts/dev-image-id.sh); each launch
# then uses that same ID, so a concurrent refresh cannot swap the image.
DEV_ID    := id=$$(bash scripts/dev-image-id.sh check '$(ENGINE)' '$(DEV_IID)' '$(DEV_INPUTS)') || exit 1;
DEV_COMMIT := bash scripts/dev-image-id.sh commit '$(ENGINE)' '$(DEV_IID)' '$(DEV_INPUTS)' '$(DEV_IID).tmp'

ifeq ($(notdir $(ENGINE)),podman)
DEV_USER := --userns=keep-id
else
DEV_USER := --user $(shell id -u):$(shell id -g)
endif

# The checkout is mounted read-only, so the change's own code (its tests run
# in make verify) cannot rewrite the gate's files, the ratchet or .git that
# later steps read. The build and lint caches (/cache) are a fresh tmpfs for
# each run, so nothing one run compiles is reused by the next.
DEV_SRC     := -v "$(CURDIR):/src:ro,z" -w /src -e STP_DEV_INPUTS=$(DEV_INPUTS)
DEV_SCRATCH := --tmpfs /cache:rw,exec,mode=1777
# Checks: no network, no module proxy, no toolchain download, and the module
# cache read-only too.
DEV_CHECK := $(ENGINE) run --init --rm --network=none $(DEV_USER) $(DEV_SRC) \
	-v "$(DEV_CACHE)/mod:/go/pkg/mod:ro,z" $(DEV_SCRATCH) \
	-e GOPROXY=off -e GOTOOLCHAIN=local
DEV_RUN := $(DEV_ID) $(DEV_CHECK) "$$id"
# Module download only: network on, everything checked against go.sum. No
# code from the change runs here.
DEV_FETCH := $(DEV_ID) $(ENGINE) run --init --rm $(DEV_USER) $(DEV_SRC) \
	-v "$(DEV_CACHE)/mod:/go/pkg/mod:z" $(DEV_SCRATCH) "$$id"

DEV_BUILD := $(ENGINE) build --build-arg STP_DEV_INPUTS=$(DEV_INPUTS) \
	--iidfile '$(DEV_IID).tmp' -t $(DEV_TAG) -f $(DEV_FILE) $(DEV_DIR)

verify: dev-deps
	$(DEV_RUN) make verify

verify-acceptance: dev-deps
	$(DEV_RUN) make verify-acceptance IDS='$(IDS)' REPEAT='$(REPEAT)'

# The changed packages are worked out here, where git is, and passed in.
# A base ref that does not resolve fails the target.
verify-repeat: dev-deps
	@if [ -f go.mod ] && [ -n "$(BASE)" ]; then \
		pkgs=$$(python3 -I scripts/changed-packages.py "$(BASE)") || exit 1; \
		if [ -n "$$pkgs" ]; then \
			echo "verify-repeat:" $$pkgs; \
			$(DEV_RUN) make verify-repeat PKGS="$$(echo $$pkgs)" REPEAT='$(REPEAT)'; \
		else echo "verify-repeat: no changed Go packages"; fi; \
	else echo "verify-repeat: nothing to repeat"; fi

# Compare the tests the change is judged by (Test_AT_NN for each id in IDS,
# under tests/acceptance/) with their copy where the change left BASE (the
# merge base), and fail if a failing check was weakened or dropped (AGENTS.md
# rule 3; tools/rulecheck). That copy is taken here, where git is, after
# verify, into a new host directory outside the checkout that no check
# container could write, and is mounted read-only for this one run. A base ref
# that does not resolve, or a copy that cannot be taken whole, fails the
# target.
verify-judged: dev-deps
	@if [ -z "$(IDS)" ]; then echo "verify-judged: no judged tests yet"; exit 0; fi; \
	test -n "$(BASE)" || { echo "verify-judged: BASE is required"; exit 1; }; \
	fork=$$(git merge-base "$(BASE)" HEAD) || { echo "verify-judged: no merge base of '$(BASE)' and HEAD"; exit 1; }; \
	snap=$$(mktemp -d "$(DEV_CACHE)/build/judged.XXXXXX") || exit 1; trap 'rm -rf "$$snap"' EXIT; \
	python3 -I scripts/export-base-tests.py "$$fork" "$$snap" || exit 1; \
	$(DEV_ID) $(DEV_CHECK) -v "$$snap:/judged-base:ro,z" "$$id" \
		make verify-judged IDS='$(IDS)' BASEDIR=/judged-base

# Red first: every Go test the change adds (HEAD, compared with where it left
# BASE) must pass on the branch, and fail on base: base's code with the
# branch's test code (tools/verifyred). Both trees are taken here, where git
# is, from commits, so uncommitted changes fail the target. They are piped into
# the containers, which hold them on their own tmpfs: nothing is written on the
# host. Base's modules are downloaded first, from base's go.sum; no code from
# the change runs there. The two sides run in separate containers, without a
# network, and both run even when the first fails.
verify-red: dev-deps
	@test -n "$(BASE)" || { echo "verify-red: BASE is required"; exit 1; }; \
	dirty=$$(git status --porcelain --untracked-files=normal) || exit 1; \
	if [ -n "$$dirty" ]; then echo "verify-red: uncommitted changes; verify-red judges commits:"; echo "$$dirty"; exit 1; fi; \
	fork=$$(git merge-base "$(BASE)" HEAD) || { echo "verify-red: no merge base of '$(BASE)' and HEAD"; exit 1; }; \
	head=$$(git rev-parse --verify 'HEAD^{commit}') || exit 1; \
	$(DEV_ID) \
	python3 -I scripts/export-tree.py "fork=$$fork" | \
		$(ENGINE) run --init --rm -i $(DEV_USER) -v "$(DEV_CACHE)/mod:/go/pkg/mod:z" $(DEV_SCRATCH) "$$id" \
		bash -euc 'mkdir /cache/red; tar -x -C /cache/red -f -; test -f /cache/red/complete; cd /cache/red/fork; if [ -s go.sum ]; then go mod download -x; fi' || \
		{ echo "verify-red: cannot download base's modules"; exit 1; }; \
	failed=0; \
	for side in branch base; do \
		python3 -I scripts/export-tree.py "fork=$$fork" "head=$$head" | \
			$(DEV_CHECK) -i "$$id" \
			bash -euc 'mkdir /cache/red; tar -x -C /cache/red -f -; test -f /cache/red/complete; exec make verify-red SIDE="$$0" FORKDIR=/cache/red/fork HEADDIR=/cache/red/head' "$$side" || \
			failed=1; \
	done; \
	if [ "$$failed" -ne 0 ]; then echo "verify-red: FAIL"; exit 1; fi; \
	echo "verify-red: PASS"

# The quality checks (tools/quality), both of the commit at HEAD against where
# it left BASE. fuzz: every exported function that the change adds or changes,
# and that takes input from outside, is called by a fuzz target. coverage: at
# least 90% of the changed lines of Go that hold statements are run by the tests
# of their own package (D-28, provisional). scripts/quality-input.py takes both
# trees from git, here, and pipes them into the check's container, which holds
# them on its own tmpfs: nothing is written on the host. Each check runs in a
# container of its own, without a network, the fuzz check first, which runs none
# of the change's tests; both run even when the first fails. Uncommitted changes
# are not judged.
verify-quality: dev-deps
	@test -n "$(BASE)" || { echo "verify-quality: BASE is required"; exit 1; }; \
	head=$$(git rev-parse --verify 'HEAD^{commit}') || exit 1; \
	$(DEV_ID) \
	failed=0; \
	for check in fuzz coverage; do \
		python3 -I scripts/quality-input.py "$(BASE)" "$$head" | \
			$(DEV_CHECK) -i "$$id" \
			bash -euc 'mkdir /cache/quality; IFS= read -r request; printf "%s\n" "$$request" >/cache/quality/request.json; tar -x -C /cache/quality -f -; test -f /cache/quality/complete; chmod -R a-w /cache/quality; exec make --no-print-directory verify-quality CHECK="$$0" QUALITY=/cache/quality' "$$check" || \
			failed=1; \
	done; \
	if [ "$$failed" -ne 0 ]; then echo "verify-quality: FAIL"; exit 1; fi; \
	echo "verify-quality: PASS"

# The mutation check (tools/mutation), of the commit at HEAD against where it
# left BASE: tests must kill at least 70% of the mutants of the functions the
# change adds or changes (D-29, provisional). The input is that of
# verify-quality, from scripts/quality-input.py, piped into one container without
# a network, which holds both trees, the build cache and the runs' temporary
# directories on its own tmpfs: the check writes nothing on the host, and
# whatever else a test writes goes with the container. Every mutant is run there,
# so this takes far longer than the other checks, and scripts/gate.sh does not
# run it. MUTATION_JOBS, if set, is how many test runs go on at one time.
# Uncommitted changes are not judged.
verify-mutation: dev-deps
	@test -n "$(BASE)" || { echo "verify-mutation: BASE is required"; exit 1; }; \
	case "$$MUTATION_JOBS" in *[!0-9]*) echo "verify-mutation: MUTATION_JOBS must be a number"; exit 1;; esac; \
	head=$$(git rev-parse --verify 'HEAD^{commit}') || exit 1; \
	$(DEV_ID) \
	python3 -I scripts/quality-input.py "$(BASE)" "$$head" | \
		$(DEV_CHECK) -i "$$id" \
		bash -euc 'mkdir /cache/mutation; IFS= read -r request; printf "%s\n" "$$request" >/cache/mutation/request.json; tar -x -C /cache/mutation -f -; test -f /cache/mutation/complete; chmod -R a-w /cache/mutation; exec make --no-print-directory verify-mutation MUTATION=/cache/mutation MUTATION_JOBS="$$0"' "$$MUTATION_JOBS" || \
		{ echo "verify-mutation: FAIL"; exit 1; }; \
	echo "verify-mutation: PASS"

# The unit loop (tools/unitloop): quick feedback while a task is built one
# function at a time. Not a gate: scripts/gate.sh alone decides. The unit spec
# is described in scripts/unit-input.py, which reads it from the commit
# SPEC_COMMIT, never from the working tree.
#
# Neither target builds the image or downloads a module, so neither uses the
# network; run make dev-deps once first. Unlike a check of the gate, they keep
# the Go build cache between runs, which is what keeps them short: one directory
# for each checkout and image under $(DEV_CACHE)/unit, which no other target
# mounts. Code from the change can write to it. Delete it at any time.
#
# unit-check runs one package's tests once. next-unit runs each package that has
# a unit ready to run once, up to the first unfinished unit, and a few more
# times when such a run fails (tools/unitloop). Each run takes as long as that
# package's tests under the race detector.
#
# UNIT_PREPARE sets id (the image) and cache (the build cache's directory).
UNIT_PREPARE = id=$$(bash scripts/dev-image-id.sh check '$(ENGINE)' '$(DEV_IID)' '$(DEV_INPUTS)') || \
		{ echo "unit loop: no toolchain image for these inputs; run make dev-deps once (it uses the network)"; exit 1; }; \
	key=$$(printf '%s %s' '$(CURDIR)' '$(DEV_INPUTS)' | sha256sum | cut -c1-32) || exit 1; \
	cache="$(DEV_CACHE)/unit/$$key"; mkdir -p "$$cache" || exit 1
# The request, and for next-unit the tree, come in on standard input and are
# held on the container's own tmpfs: no other file is written on the host.
UNIT_RUN = $(ENGINE) run --init --rm -i --network=none $(DEV_USER) $(DEV_SRC) \
	-v "$(DEV_CACHE)/mod:/go/pkg/mod:ro,z" -v "$$cache:/cache:z" --tmpfs /judge:rw,exec,mode=1777 \
	-e GOPROXY=off -e GOTOOLCHAIN=local

# Judges the working tree, committed or not.
unit-check: dev-check-host
	@test -n "$$SPEC" && test -n "$$SPEC_COMMIT" && test -n "$$UNIT" || \
		{ echo "usage: make unit-check SPEC=<unit spec> SPEC_COMMIT=<id> UNIT=<package>:<function> [BASE=<ref>]"; exit 1; }; \
	$(UNIT_PREPARE); \
	request=$$(python3 -I scripts/unit-input.py check "$$SPEC_COMMIT" "$$SPEC" "$$UNIT" "$${BASE:-origin/main}") || exit 1; \
	printf '%s\n' "$$request" | \
		$(UNIT_RUN) "$$id" bash -euc 'cat >/judge/request.json; exec make --no-print-directory unit-check'

# Judges the commit at HEAD, so that the answer comes from what is in git. The
# stream holds bytes a shell variable cannot, so it goes straight through the
# pipe; if the script fails it writes nothing, and the container fails too.
next-unit: dev-check-host
	@test -n "$$SPEC" && test -n "$$SPEC_COMMIT" || \
		{ echo "usage: make next-unit SPEC=<unit spec> SPEC_COMMIT=<id>"; exit 1; }; \
	$(UNIT_PREPARE); \
	head=$$(git rev-parse --verify 'HEAD^{commit}') || exit 1; \
	python3 -I scripts/unit-input.py next "$$SPEC_COMMIT" "$$SPEC" "$$head" | \
		$(UNIT_RUN) "$$id" bash -euc 'IFS= read -r request; printf "%s\n" "$$request" >/judge/request.json; tar -x -C /judge -f -; test -f /judge/complete; chmod -R a-w /judge/head; exec make --no-print-directory next-unit'

dev-check-host:
	@test -n "$(ENGINE)" || { echo "need podman or docker"; exit 1; }
	@echo '$(DEV_INPUTS)' | grep -qxE '[0-9a-f]{64}' || { echo "could not hash $(DEV_DIR)"; exit 1; }
	@mkdir -p "$(DEV_CACHE)/mod" "$(DEV_CACHE)/build"

# Reuse the recorded image only if the record holds an immutable ID that
# inspects as itself and carries the label for these inputs; otherwise build
# it and record the new ID.
dev-image: dev-check-host
	@if id=$$(bash scripts/dev-image-id.sh check '$(ENGINE)' '$(DEV_IID)' '$(DEV_INPUTS)'); then \
		echo "dev-image: $$id ($(DEV_INPUTS))"; \
	else \
		echo "dev-image: building for inputs $(DEV_INPUTS)"; \
		rm -f '$(DEV_IID)' '$(DEV_IID).tmp'; \
		$(DEV_BUILD) && $(DEV_COMMIT); \
	fi

dev-image-refresh: dev-check-host
	rm -f '$(DEV_IID)' '$(DEV_IID).tmp'
	$(DEV_BUILD) --no-cache
	$(DEV_COMMIT)

dev-deps: dev-image
	@if [ -s go.sum ]; then $(DEV_FETCH) go mod download -x; fi

dev-shell: dev-deps
	$(DEV_ID) $(ENGINE) run --init --rm -it --network=none $(DEV_USER) \
		-v "$(CURDIR):/src:z" -w /src -e STP_DEV_INPUTS=$(DEV_INPUTS) \
		-v "$(DEV_CACHE)/mod:/go/pkg/mod:z" -v "$(DEV_CACHE)/build:/cache:z" \
		-e GOPROXY=off -e GOTOOLCHAIN=local "$$id" bash

# Apply every fixture in tests/gate-selftest to a scratch copy of this working
# tree and require the verdict each case states (scripts/gate-selftest.py).
# Runs on the host: a task case runs the workflow's steps for real up to its
# Gate step; then a gate case runs the Gate step, and a verify or acceptance
# case runs its make target directly in that tree, which starts the image.
#   make gate-selftest                       every case; exits 0 only if every
#                                            fixture gets its stated verdict
#                                            (a pending case the gate accepts
#                                            today fails it)
#   make gate-selftest CASES="title-missing" these cases plus the known-good
#                                            ones; partial, never exits 0
# Every verdict, PENDING included, is printed. Nothing lets a run with a
# pending case that the gate accepts exit 0. The runner's own checks
# (scripts/gate-selftest-check.py: broken copies it must fail) run first.
gate-selftest: dev-image
	python3 -I scripts/gate-selftest-check.py
	python3 -I scripts/gate-selftest.py $(foreach c,$(CASES),--case '$(c)')

.PHONY: dev-check-host dev-image dev-image-refresh dev-deps dev-shell gate-selftest

# The milestone demonstration (docs/HANDOFF.md section 30), with its output.
# Not a gate step: make verify runs it among the other tests. PROVISIONAL
# (docs/requests/T-003.md).
demo: dev-deps
	$(DEV_RUN) make demo

.PHONY: demo

else
# ----------------------------------------------- inside the toolchain image

# STP_DEV_CONTAINER alone is not trusted. Refuse to run any check unless this
# is the image built from the inputs the host expects, and it has no network
# interface but loopback, and the checkout and module cache are read-only (so
# the change's tests cannot rewrite what later steps read).
in-image:
	@test -r /etc/stp-dev/inputs || { echo "STP_DEV_CONTAINER=1 but this is not the toolchain image; unset it and run make on the host"; exit 1; }
	@test -n "$(STP_DEV_INPUTS)" && [ "$$(cat /etc/stp-dev/inputs)" = "$(STP_DEV_INPUTS)" ] || { echo "toolchain image was built from inputs $$(cat /etc/stp-dev/inputs), expected '$(STP_DEV_INPUTS)'"; exit 1; }
	@nets=$$(ls /sys/class/net) || exit 1; [ "$$nets" = "lo" ] || { echo "checks must run with networking disabled; interfaces:" $$nets; exit 1; }
	@python3 -I scripts/check-readonly-mounts.py "$(CURDIR)" /go/pkg/mod

# Fails unless /opt/vulndb/SNAPSHOT has a well-formed fetch time, database
# modified time and archive SHA-256, and was fetched within
# VULNDB_MAX_AGE_DAYS (and not in the future).
vulndb-fresh:
	@python3 -I scripts/check-vulndb-snapshot.py /opt/vulndb/SNAPSHOT '$(VULNDB_MAX_AGE_DAYS)'

# The Python tests of the playbooks' scripts (docs/PROCESS.md section 12). Each
# makes its own repositories in a temporary directory and has stand-ins for make,
# npm and node. harness.test.ts, beside them, needs node and the plugin's code,
# which the image does not hold: it is not run here.
PLAYBOOK_TESTS := .paseo/plugins/playbooks/tests

# `go list` failing fails the gate. An empty module is reported, not hidden.
# The Python test files run last, all at one time. They share the read-only
# checkout and the container's /tmp, where each makes directories of its own.
# Each file is named before it is waited for, so a hang shows where. Each exit
# status is collected by process id (128 + N: killed by signal N), all files
# run even when one fails, and the last line names those that failed. The logs'
# directory goes with the container.
verify: in-image vulndb-fresh
	$(MAKE) -C clapet test BUILD=/tmp/clapet-build
	python3 -I tools/plan.py check
	@echo "== golden vectors: the reference decoder agrees with every one (tools/refdecode.py)"
	python3 -I tools/refdecode.py
	@echo "== format"
	@out=$$(gofmt -l . 2>&1); status=$$?; \
	if [ "$$status" -ne 0 ] || [ -n "$$out" ]; then echo "gofmt: exit $$status; failed or needs formatting:"; echo "$$out"; exit 1; fi
	@pkgs=$$(go list ./...) || exit 1; \
	if [ -z "$$pkgs" ]; then echo "verify: no Go packages yet; vet, lint, vulnerability scan and tests have nothing to check"; exit 0; fi; \
	set -e; \
	echo "== vet"; go vet ./...; \
	echo "== rules: no skip, sleep, retry or network in tests; no crypto outside internal/crypto"; go run ./tools/rulecheck lint; \
	echo "== vet, as the images are built (deploy/podman/Containerfile)"; CGO_ENABLED=0 go vet ./...; \
	echo "== lint"; golangci-lint run --config $(GOLANGCI_CONFIG) ./...; \
	echo "== vulnerabilities"; govulncheck -db $(VULNDB) ./...; \
	module=$$(go list -m); acc=; rest=; \
	for p in $$pkgs; do case "$$p" in "$$module"/tests/acceptance|"$$module"/tests/acceptance/*) acc="$$acc $$p";; *) rest="$$rest $$p";; esac; done; \
	echo "== test"; \
	if [ -n "$$rest" ]; then go test -race -count=1 $$rest; fi; \
	if [ -n "$$acc" ]; then \
		echo "verify: Test_AT_NN functions in tests/acceptance are not run here; verify-acceptance runs the required ids"; \
		go test -race -count=1 -skip '$(ACCEPTANCE_TESTS)' $$acc; \
	fi
	@echo "== Python tests, side by side"; \
	set -- tools/test_plan.py tools/test_roadmap.py tools/test_bundle_scope.py tools/test_refdecode.py \
		tools/test_unit_input.py tools/test_quality_input.py tools/test_mutation_make.py \
		tools/test_gate_files.py tools/test_verify_repeat.py \
		$(PLAYBOOK_TESTS)/test_*.py; \
	for t; do if [ ! -f "$$t" ]; then echo "verify: no Python test file $$t"; exit 1; fi; done; \
	logs=$$(mktemp -d) || exit 1; \
	pids=; n=0; \
	for t; do n=$$((n + 1)); python3 -I "$$t" >"$$logs/$$n" 2>&1 & pids="$$pids $$!"; done; \
	n=0; failed=; \
	for pid in $$pids; do \
		n=$$((n + 1)); status=0; echo "python3 -I $$1"; wait "$$pid" || status=$$?; \
		cat "$$logs/$$n" || failed="$$failed $$1(output lost)"; \
		if [ "$$status" -ne 0 ]; then failed="$$failed $$1(exit $$status)"; echo "verify: FAIL: $$1 exited $$status"; fi; \
		shift; \
	done; \
	if [ "$$#" -ne 0 ]; then echo "verify: FAIL: no result for $$*"; exit 1; fi; \
	if [ -n "$$failed" ]; then echo "verify: FAIL: Python tests:$$failed"; exit 1; fi

# Run the named acceptance tests (space-separated ids such as "AT-01 AT-02").
# Test functions are named Test_AT_NN. Every named id must run and pass: the
# go test -json events must hold a "pass" for exactly that test name, and no
# "skip" or "fail" (scripts/check-acceptance.py). They run once, then REPEAT
# times with the race detector under the same rule, 10 minutes allowed a pass.
verify-acceptance: in-image
	@if [ -z "$(IDS)" ]; then echo "verify-acceptance: nothing required yet"; exit 0; fi; \
	if [ ! -d tests/acceptance ]; then echo "verify-acceptance: $(IDS) required but tests/acceptance is missing"; exit 1; fi; \
	pattern="^Test_($$(echo $(IDS) | tr '-' '_' | tr ' ' '|'))$$"; \
	events=$$(mktemp) || exit 1; trap 'rm -f "$$events"' EXIT; \
	go test -json -count=1 -run "$$pattern" ./tests/acceptance/... >"$$events"; status=$$?; \
	if [ "$$status" -ne 0 ]; then cat "$$events"; echo "verify-acceptance: go test exited $$status"; exit 1; fi; \
	python3 -I scripts/check-acceptance.py "$$events" $(IDS) || exit 1; \
	echo "verify-acceptance: repeating $(IDS) $(REPEAT) times with the race detector"; \
	go test -json -race -count=$(REPEAT) -timeout "$$((10 * $(REPEAT)))m" -run "$$pattern" ./tests/acceptance/... >"$$events"; status=$$?; \
	if [ "$$status" -ne 0 ]; then cat "$$events"; echo "verify-acceptance: repeated go test exited $$status"; exit 1; fi; \
	python3 -I scripts/check-acceptance.py "$$events" $(IDS)

# Run the tests of the given packages many times. A test that fails once in
# REPEAT runs is a failing test. Each package gets 10 minutes a pass, as in
# verify-acceptance; the limit is a ceiling, so a test that hangs still fails.
# Test_AT_NN in tests/acceptance are left to
# verify-acceptance, which repeats the required ids. The other tests there,
# the self-tests, get verify-acceptance's limit, 10 minutes a pass, and must
# also finish within REPEAT times SELFTEST_PASS_SECONDS. If any given package
# is under tests/acceptance, all of tests/acceptance/... is run and timed: a
# changed helper or fake can slow the tests of an unchanged package. A first
# run that selects no test compiles the packages, so compiling them is not timed.
verify-repeat: in-image
	@if [ -z "$(PKGS)" ]; then echo "verify-repeat: nothing to repeat"; exit 0; fi; \
	acc=; rest=; \
	for d in $(PKGS); do case "$$d" in ./tests/acceptance|./tests/acceptance/*) acc="$$acc $$d";; *) rest="$$rest $$d";; esac; done; \
	if [ -n "$$rest" ]; then go test -race -count=$(REPEAT) -timeout "$$((10 * $(REPEAT)))m" $$rest || exit 1; fi; \
	if [ -z "$$acc" ]; then exit 0; fi; \
	acc="./tests/acceptance/... $$acc"; \
	go test -race -count=1 -run '^$$' $$acc || exit 1; \
	start=$$(date +%s) || exit 1; \
	go test -race -count=$(REPEAT) -timeout "$$((10 * $(REPEAT)))m" -skip '$(ACCEPTANCE_TESTS)' $$acc || exit 1; \
	end=$$(date +%s) || exit 1; \
	took=$$((end - start)); budget=$$(($(SELFTEST_PASS_SECONDS) * $(REPEAT))); \
	echo "verify-repeat: self-tests took $${took}s for $(REPEAT) passes; budget $${budget}s"; \
	if [ "$$took" -gt "$$budget" ]; then echo "verify-repeat: self-tests are over their time budget ($(SELFTEST_PASS_SECONDS)s a pass)"; exit 1; fi

# Fail if a judged test lost a failing check compared with BASE's copy, which
# the host extracted and mounted read-only at BASEDIR.
verify-judged: in-image
	@if [ -z "$(IDS)" ]; then echo "verify-judged: no judged tests yet"; exit 0; fi; \
	test -d "$(BASEDIR)" || { echo "verify-judged: BASEDIR '$(BASEDIR)' is not a directory"; exit 1; }; \
	python3 -I scripts/check-readonly-mounts.py "$(BASEDIR)" || exit 1; \
	go run ./tools/rulecheck judged -base "$(BASEDIR)" $(IDS)

# One side of verify-red. FORKDIR and HEADDIR are the trees the host piped in;
# the tool copies what it runs into a directory of its own before any code from
# the change runs.
verify-red: in-image
	@case "$(SIDE)" in branch|base) ;; *) echo "verify-red: SIDE must be branch or base, not '$(SIDE)'"; exit 1;; esac; \
	test -d "$(FORKDIR)" && test -d "$(HEADDIR)" || { echo "verify-red: FORKDIR '$(FORKDIR)' and HEADDIR '$(HEADDIR)' must be directories"; exit 1; }; \
	go run ./tools/verifyred -side '$(SIDE)' -fork "$(FORKDIR)" -head "$(HEADDIR)" -work /cache/verify-red

# One check of verify-quality. QUALITY holds the request and the two trees the
# host piped in; the tool is built from the checkout, not from them. QUALITY and
# QUALITY_BIN are variables so that tools/test_quality_input.py can run this
# recipe in a directory of its own.
QUALITY     := /cache/quality
QUALITY_BIN := /tmp/quality

verify-quality: in-image
	@case "$(CHECK)" in fuzz|coverage) ;; *) echo "verify-quality: CHECK must be fuzz or coverage, not '$(CHECK)'"; exit 1;; esac; \
	test -f '$(QUALITY)/complete' || { echo "verify-quality: no complete input in $(QUALITY)"; exit 1; }; \
	go build -o '$(QUALITY_BIN)' ./tools/quality || exit 1; \
	'$(QUALITY_BIN)' -check '$(CHECK)' -input '$(QUALITY)'

# The mutation check in the image. MUTATION holds the request and the two trees
# the host piped in; the tool is built from the checkout, not from them. What it
# writes goes under MUTATION_TMP, on the tmpfs, so that an edit that writes
# without end fills that and not the host's disk. The three are variables so
# that tools/test_mutation_make.py can run this recipe in directories of its own.
MUTATION     := /cache/mutation
MUTATION_BIN := /tmp/mutation
MUTATION_TMP := /cache/t

verify-mutation: in-image
	@test -f '$(MUTATION)/complete' || { echo "verify-mutation: no complete input in $(MUTATION)"; exit 1; }; \
	go build -o '$(MUTATION_BIN)' ./tools/mutation || exit 1; \
	mkdir -p '$(MUTATION_TMP)' || exit 1; \
	TMPDIR='$(MUTATION_TMP)' '$(MUTATION_BIN)' -input '$(MUTATION)' -jobs "$${MUTATION_JOBS:-0}"

# The container side of the unit loop. The checkout is read-only; the tool is
# built from it. JUDGE is where the host's side puts the request and the tree.
# It and UNITLOOP_BIN are variables so that tools/test_unit_input.py can run
# these recipes in a directory of its own.
JUDGE        := /judge
UNITLOOP_BIN := /tmp/unitloop
UNITLOOP = test -s '$(JUDGE)/request.json' && go build -o '$(UNITLOOP_BIN)' ./tools/unitloop && \
	'$(UNITLOOP_BIN)' -input '$(JUDGE)/request.json'

unit-check: in-image
	@$(UNITLOOP) -mode check -root "$(CURDIR)"

# The tree judged is the one the host piped in.
next-unit: in-image
	@test -f '$(JUDGE)/complete' || { echo "next-unit: no complete tree in $(JUDGE)"; exit 1; }
	@$(UNITLOOP) -mode next -root '$(JUDGE)/head'

gate-selftest:
	@echo "gate-selftest runs on the host: it needs git and the container engine"; exit 1

.PHONY: in-image vulndb-fresh gate-selftest

# go test exits 0 when -run matches no test, so the test's own PASS line is
# required too: a demonstration that did not run fails.
demo: in-image
	@out=$$(go test -race -count=1 -v -run '^TestMilestoneDemo$$' ./tests/end-to-end/ 2>&1); status=$$?; \
	printf '%s\n' "$$out"; \
	if [ "$$status" -ne 0 ]; then echo "demo: go test exited $$status"; exit 1; fi; \
	printf '%s\n' "$$out" | grep -q '^--- PASS: TestMilestoneDemo (' || { echo "demo: TestMilestoneDemo did not run and pass"; exit 1; }

.PHONY: demo

endif

.PHONY: verify verify-acceptance verify-repeat verify-judged verify-red verify-quality verify-mutation unit-check next-unit
