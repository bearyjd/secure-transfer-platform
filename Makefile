# The gate's commands. Everything here must be deterministic and offline.

REPEAT ?= 20

verify:
	$(MAKE) -C clapet test
	python3 tools/plan.py check
	@if [ -f go.mod ]; then \
		test -z "$$(gofmt -l . | tee /dev/stderr)" && \
		go vet ./... && \
		go test -race -count=1 ./... ; \
	else echo "verify: no Go module yet (T-003)"; fi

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

# Run the tests of every package changed since BASE many times. A test that
# fails once in REPEAT runs is a failing test.
verify-repeat:
	@if [ -f go.mod ] && [ -n "$(BASE)" ]; then \
		pkgs=$$(git diff --name-only $(BASE)...HEAD -- '*.go' | xargs -r -n1 dirname | sort -u | sed 's|^|./|'); \
		if [ -n "$$pkgs" ]; then go test -race -count=$(REPEAT) $$pkgs; fi; \
	else echo "verify-repeat: nothing to repeat"; fi

.PHONY: verify verify-acceptance verify-repeat
