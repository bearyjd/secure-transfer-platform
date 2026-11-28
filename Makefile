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
# The hash of every file in deploy/dev, the image's whole build context.
DEV_INPUTS := $(shell cd $(DEV_DIR) && find . -type f -print | LC_ALL=C sort | \
	xargs -r sha256sum | sha256sum | cut -c1-64)
DEV_TAG   := localhost/stp-dev:$(shell echo '$(DEV_INPUTS)' | cut -c1-16)
DEV_CACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/stp-dev
# The ID of the image built from DEV_INPUTS, written by the build. Checks run
# by this ID, never by the tag, so a retagged or replaced image is not used.
DEV_IID   := $(DEV_CACHE)/image-$(DEV_INPUTS).id

ifeq ($(notdir $(ENGINE)),podman)
DEV_USER := --userns=keep-id
else
DEV_USER := --user $(shell id -u):$(shell id -g)
endif

DEV_MOUNTS := -v "$(CURDIR):/src:z" -w /src \
	-v "$(DEV_CACHE)/mod:/go/pkg/mod:z" -v "$(DEV_CACHE)/build:/cache:z" \
	-e STP_DEV_INPUTS=$(DEV_INPUTS)
# Checks: no network, no module proxy, no toolchain download.
DEV_RUN := $(ENGINE) run --rm --network=none $(DEV_USER) $(DEV_MOUNTS) \
	-e GOPROXY=off -e GOTOOLCHAIN=local "$$(cat '$(DEV_IID)')"
# Module download only: network on, everything checked against go.sum.
DEV_FETCH := $(ENGINE) run --rm $(DEV_USER) $(DEV_MOUNTS) "$$(cat '$(DEV_IID)')"

DEV_BUILD := $(ENGINE) build --build-arg STP_DEV_INPUTS=$(DEV_INPUTS) \
	--iidfile '$(DEV_IID).tmp' -t $(DEV_TAG) -f $(DEV_FILE) $(DEV_DIR)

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

dev-check-host:
	@test -n "$(ENGINE)" || { echo "need podman or docker"; exit 1; }
	@echo '$(DEV_INPUTS)' | grep -qxE '[0-9a-f]{64}' || { echo "could not hash $(DEV_DIR)"; exit 1; }
	@mkdir -p "$(DEV_CACHE)/mod" "$(DEV_CACHE)/build"

# Reuse the recorded image only if it still exists and carries the label for
# these inputs; otherwise build it and record the new ID.
dev-image: dev-check-host
	@id=$$(cat '$(DEV_IID)' 2>/dev/null) || id=; \
	if [ -n "$$id" ] && [ "$$($(ENGINE) image inspect --format '{{index .Config.Labels "stp.dev.inputs"}}' "$$id" 2>/dev/null)" = "$(DEV_INPUTS)" ]; then \
		echo "dev-image: $$id ($(DEV_INPUTS))"; \
	else \
		echo "dev-image: building for inputs $(DEV_INPUTS)"; \
		rm -f '$(DEV_IID)' '$(DEV_IID).tmp'; \
		$(DEV_BUILD) && mv '$(DEV_IID).tmp' '$(DEV_IID)'; \
	fi

dev-image-refresh: dev-check-host
	rm -f '$(DEV_IID)' '$(DEV_IID).tmp'
	$(DEV_BUILD) --no-cache
	mv '$(DEV_IID).tmp' '$(DEV_IID)'

dev-deps: dev-image
	@if [ -s go.sum ]; then $(DEV_FETCH) go mod download -x; fi

dev-shell: dev-deps
	$(ENGINE) run --rm -it --network=none $(DEV_USER) $(DEV_MOUNTS) \
		-e GOPROXY=off -e GOTOOLCHAIN=local "$$(cat '$(DEV_IID)')" bash

.PHONY: dev-check-host dev-image dev-image-refresh dev-deps dev-shell

else
# ----------------------------------------------- inside the toolchain image

# STP_DEV_CONTAINER alone is not trusted. Refuse to run any check unless this
# is the image built from the inputs the host expects, and it has no network
# interface but loopback.
in-image:
	@test -r /etc/stp-dev/inputs || { echo "STP_DEV_CONTAINER=1 but this is not the toolchain image; unset it and run make on the host"; exit 1; }
	@test -n "$(STP_DEV_INPUTS)" && [ "$$(cat /etc/stp-dev/inputs)" = "$(STP_DEV_INPUTS)" ] || { echo "toolchain image was built from inputs $$(cat /etc/stp-dev/inputs), expected '$(STP_DEV_INPUTS)'"; exit 1; }
	@nets=$$(ls /sys/class/net) || exit 1; [ "$$nets" = "lo" ] || { echo "checks must run with networking disabled; interfaces:" $$nets; exit 1; }

# Fails unless /opt/vulndb/SNAPSHOT says it was fetched within
# VULNDB_MAX_AGE_DAYS (and not in the future).
vulndb-fresh:
	@fetched=$$(sed -n 's/^fetched_at_unix=//p' /opt/vulndb/SNAPSHOT 2>/dev/null); \
	now=$$(date -u +%s); \
	case "$$fetched" in ''|*[!0-9]*) echo "vulnerability database snapshot has no fetch time"; exit 1;; esac; \
	age=$$(( now - fetched )); \
	if [ "$$age" -lt 0 ] || [ "$$age" -gt $$(( $(VULNDB_MAX_AGE_DAYS) * 86400 )) ]; then \
		echo "vulnerability database snapshot fetched $$(sed -n 's/^fetched_at=//p' /opt/vulndb/SNAPSHOT), $$(( age / 86400 )) days ago; limit $(VULNDB_MAX_AGE_DAYS). Run make dev-image-refresh"; exit 1; \
	fi; \
	echo "== vulnerability database snapshot:" $$(grep -E '^(fetched_at|db_modified|zip_sha256)=' /opt/vulndb/SNAPSHOT)

# `go list` failing fails the gate. An empty module is reported, not hidden.
verify: in-image vulndb-fresh
	$(MAKE) -C clapet test
	python3 tools/plan.py check
	@echo "== format"
	@out=$$(gofmt -l . 2>&1); status=$$?; \
	if [ "$$status" -ne 0 ] || [ -n "$$out" ]; then echo "gofmt: exit $$status; failed or needs formatting:"; echo "$$out"; exit 1; fi
	@pkgs=$$(go list ./...) || exit 1; \
	if [ -z "$$pkgs" ]; then echo "verify: no Go packages yet; vet, lint, vulnerability scan and tests have nothing to check"; exit 0; fi; \
	set -e; \
	echo "== vet"; go vet ./...; \
	echo "== lint"; golangci-lint run --config $(GOLANGCI_CONFIG) ./...; \
	echo "== vulnerabilities"; govulncheck -db $(VULNDB) ./...; \
	echo "== test"; go test -race -count=1 ./...

# Run the named acceptance tests (space-separated ids such as "AT-01 AT-02").
# Test functions are named Test_AT_NN. Every named id must run and pass.
verify-acceptance: in-image
	@if [ -z "$(IDS)" ]; then echo "verify-acceptance: nothing required yet"; exit 0; fi; \
	if [ ! -d tests/acceptance ]; then echo "verify-acceptance: $(IDS) required but tests/acceptance is missing"; exit 1; fi; \
	pattern="^Test_($$(echo $(IDS) | tr '-' '_' | tr ' ' '|'))$$"; \
	out=$$(go test -count=1 -v -run "$$pattern" ./tests/acceptance/... 2>&1) || { echo "$$out"; exit 1; }; \
	for id in $(IDS); do \
		echo "$$out" | grep -q -- "--- PASS: Test_$$(echo $$id | tr '-' '_') " || { echo "$$out"; echo "verify-acceptance: $$id did not run and pass"; exit 1; }; \
	done; echo "verify-acceptance: $(IDS) pass"

# Run the tests of the given packages many times. A test that fails once in
# REPEAT runs is a failing test.
verify-repeat: in-image
	@if [ -n "$(PKGS)" ]; then go test -race -count=$(REPEAT) $(PKGS); \
	else echo "verify-repeat: nothing to repeat"; fi

.PHONY: in-image vulndb-fresh

endif

.PHONY: verify verify-acceptance verify-repeat
