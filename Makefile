# The gate's commands. Everything here must be deterministic and offline.
#
# Every check runs inside the pinned toolchain image (deploy/dev/Containerfile)
# with networking disabled. The host needs only make, git, python3 and podman
# (or docker). Two steps use the network, before any check runs, and both are
# verified: building the image (base pinned by digest, tools checked against
# the Go checksum database) and downloading modules listed in go.sum.
#
#   make verify                       format, vet, lint, vulnerability scan, tests
#   make verify-acceptance IDS="AT-01 AT-02"
#   make verify-repeat BASE=origin/main
#   make dev-shell                    a shell inside the image
#   make dev-image-refresh            rebuild the image, new vulnerability snapshot

REPEAT ?= 20

GOLANGCI_CONFIG := deploy/dev/golangci.yml
VULNDB          := file:///opt/vulndb

ifeq ($(STP_DEV_CONTAINER),)
# ---------------------------------------------------------------- host side

ENGINE    ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null)
DEV_FILE  := deploy/dev/Containerfile
DEV_IMAGE := localhost/stp-dev:$(shell sha256sum $(DEV_FILE) | cut -c1-16)
DEV_CACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/stp-dev

ifeq ($(notdir $(ENGINE)),podman)
DEV_USER := --userns=keep-id
else
DEV_USER := --user $(shell id -u):$(shell id -g)
endif

DEV_MOUNTS := -v "$(CURDIR):/src:z" -w /src \
	-v "$(DEV_CACHE)/mod:/go/pkg/mod:z" -v "$(DEV_CACHE)/build:/cache:z"
# Checks: no network, no module proxy, no toolchain download.
DEV_RUN := $(ENGINE) run --rm --network=none $(DEV_USER) $(DEV_MOUNTS) \
	-e GOPROXY=off -e GOTOOLCHAIN=local $(DEV_IMAGE)
# Module download only: network on, everything checked against go.sum.
DEV_FETCH := $(ENGINE) run --rm $(DEV_USER) $(DEV_MOUNTS) $(DEV_IMAGE)

verify: dev-deps
	$(DEV_RUN) make verify

verify-acceptance: dev-deps
	$(DEV_RUN) make verify-acceptance IDS='$(IDS)'

# The changed packages are worked out here, where git is, and passed in.
# A base ref that does not resolve fails the target.
verify-repeat: dev-deps
	@if [ -f go.mod ] && [ -n "$(BASE)" ]; then \
		files=$$(git diff --name-only "$(BASE)...HEAD" -- '*.go') || exit 1; \
		pkgs=$$(printf '%s\n' $$files | xargs -r -n1 dirname | sort -u | \
			while read -r d; do if [ -d "$$d" ]; then echo "./$$d"; fi; done); \
		if [ -n "$$pkgs" ]; then \
			echo "verify-repeat:" $$pkgs; \
			$(DEV_RUN) make verify-repeat PKGS="$$(echo $$pkgs)" REPEAT='$(REPEAT)'; \
		else echo "verify-repeat: no changed Go packages"; fi; \
	else echo "verify-repeat: nothing to repeat"; fi

dev-image:
	@test -n "$(ENGINE)" || { echo "need podman or docker"; exit 1; }
	@$(ENGINE) image inspect $(DEV_IMAGE) >/dev/null 2>&1 || \
		$(ENGINE) build -t $(DEV_IMAGE) -f $(DEV_FILE) deploy/dev

dev-image-refresh:
	@test -n "$(ENGINE)" || { echo "need podman or docker"; exit 1; }
	$(ENGINE) build --no-cache -t $(DEV_IMAGE) -f $(DEV_FILE) deploy/dev

dev-deps: dev-image
	@mkdir -p "$(DEV_CACHE)/mod" "$(DEV_CACHE)/build"
	@if [ -s go.sum ]; then $(DEV_FETCH) go mod download -x; fi

dev-shell: dev-deps
	$(ENGINE) run --rm -it --network=none $(DEV_USER) $(DEV_MOUNTS) \
		-e GOPROXY=off -e GOTOOLCHAIN=local $(DEV_IMAGE) bash

.PHONY: dev-image dev-image-refresh dev-deps dev-shell

else
# ----------------------------------------------- inside the toolchain image

# `go list` failing fails the gate. An empty module is reported, not hidden.
verify:
	$(MAKE) -C clapet test
	python3 tools/plan.py check
	@echo "== format"
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt: needs formatting:"; echo "$$out"; exit 1; fi
	@pkgs=$$(go list ./...) || exit 1; \
	if [ -z "$$pkgs" ]; then echo "verify: no Go packages yet; vet, lint, vulnerability scan and tests have nothing to check"; exit 0; fi; \
	set -e; \
	echo "== vet"; go vet ./...; \
	echo "== lint"; golangci-lint run --config $(GOLANGCI_CONFIG) ./...; \
	echo "== vulnerabilities (database snapshot $$(cat /opt/vulndb/SNAPSHOT))"; govulncheck -db $(VULNDB) ./...; \
	echo "== test"; go test -race -count=1 ./...

# Run the named acceptance tests (space-separated ids such as "AT-01 AT-02").
# Test functions are named Test_AT_NN.
verify-acceptance:
	@if [ -d tests/acceptance ] && [ -n "$(IDS)" ]; then \
		pattern="^Test_($$(echo $(IDS) | tr '-' '_' | tr ' ' '|'))$$"; \
		out=$$(go test -count=1 -v -run "$$pattern" ./tests/acceptance/... 2>&1) || { echo "$$out"; exit 1; }; \
		for id in $(IDS); do \
			echo "$$out" | grep -q -- "--- PASS: Test_$$(echo $$id | tr '-' '_') " || { echo "verify-acceptance: $$id did not run and pass"; exit 1; }; \
		done; echo "verify-acceptance: $(IDS) pass"; \
	else echo "verify-acceptance: nothing required yet"; fi

# Run the tests of the given packages many times. A test that fails once in
# REPEAT runs is a failing test.
verify-repeat:
	@if [ -n "$(PKGS)" ]; then go test -race -count=$(REPEAT) $(PKGS); \
	else echo "verify-repeat: nothing to repeat"; fi

endif

.PHONY: verify verify-acceptance verify-repeat
