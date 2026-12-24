# clapet: build, test and package.
#
#   make            build clapet-sim for this machine
#   make test       unit tests, ring model check, policy tests, end-to-end test
#   make image      container image (needs podman or docker)
#   make sel4       seL4 image for QEMU (needs MICROKIT_SDK, clang, ld.lld)
#   make sel4-run   boot that image in QEMU
#   make sel4-test  boot it and check routing and the kernel's write refusal

CC      ?= cc
CFLAGS  ?= -std=c11 -O2 -g -Wall -Wextra -Werror -D_GNU_SOURCE
POLICY  ?= policy/example.toml
BUILD   := build
PYTHON  ?= python3
ENGINE  ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null)

CORE_SRC := core/src/ring.c core/src/guard.c core/src/chunk.c core/src/sha256.c
SIM_SRC  := sim/main.c sim/util.c sim/ingress.c sim/guardproc.c sim/egress.c sim/audit.c
GEN      := $(BUILD)/gen/policy.c

all: $(BUILD)/clapet-sim

$(GEN): $(POLICY) tools/policyc.py
	@mkdir -p $(BUILD)/gen
	$(PYTHON) tools/policyc.py $(POLICY) $@

$(BUILD)/clapet-sim: $(CORE_SRC) $(SIM_SRC) $(GEN) sim/sim.h $(wildcard core/include/clapet/*.h)
	$(CC) $(CFLAGS) -Icore/include -Isim -o $@ $(CORE_SRC) $(SIM_SRC) $(GEN) -lpthread

$(BUILD)/test_core: tests/test_core.c $(CORE_SRC) $(GEN) $(wildcard core/include/clapet/*.h)
	$(CC) $(CFLAGS) -Icore/include -o $@ tests/test_core.c $(CORE_SRC) $(GEN) -lpthread

$(BUILD)/test_readonly: tests/test_readonly.c sim/util.c $(CORE_SRC) $(GEN)
	$(CC) $(CFLAGS) -Icore/include -Isim -o $@ tests/test_readonly.c sim/util.c $(CORE_SRC) $(GEN)

$(BUILD)/test_egress: tests/test_egress.c sim/egress.c sim/util.c sim/sim.h $(CORE_SRC) $(GEN) $(wildcard core/include/clapet/*.h)
	$(CC) $(CFLAGS) -Icore/include -Isim -o $@ tests/test_egress.c sim/util.c $(CORE_SRC) $(GEN) -lpthread

$(BUILD)/test_ingress: tests/test_ingress.c sim/ingress.c sim/util.c sim/sim.h $(CORE_SRC) $(GEN) $(wildcard core/include/clapet/*.h)
	$(CC) $(CFLAGS) -Icore/include -Isim -o $@ tests/test_ingress.c sim/util.c $(CORE_SRC) $(GEN) -lpthread

$(BUILD)/test_backlog: tests/test_backlog.c sim/egress.c sim/util.c sim/sim.h $(CORE_SRC) $(GEN) $(wildcard core/include/clapet/*.h)
	$(CC) $(CFLAGS) -Icore/include -Isim -o $@ tests/test_backlog.c sim/util.c $(CORE_SRC) $(GEN) -lpthread

$(BUILD)/test_confine: tests/test_confine.c sim/main.c sim/util.c sim/sim.h $(CORE_SRC) $(GEN) $(wildcard core/include/clapet/*.h)
	$(CC) $(CFLAGS) -Icore/include -Isim -o $@ tests/test_confine.c sim/util.c $(CORE_SRC) $(GEN)

test: $(BUILD)/clapet-sim $(BUILD)/test_core $(BUILD)/test_readonly $(BUILD)/test_egress $(BUILD)/test_ingress $(BUILD)/test_backlog $(BUILD)/test_confine
	$(BUILD)/test_core
	$(BUILD)/test_readonly
	$(BUILD)/test_egress
	$(BUILD)/test_ingress
	$(BUILD)/test_backlog
	$(BUILD)/test_confine
	$(PYTHON) tests/model_ring.py
	$(PYTHON) -m unittest -q tests/test_policyc.py
	$(PYTHON) tests/e2e.py $(BUILD)/clapet-sim

image:
	@test -n "$(ENGINE)" || { echo "need podman or docker"; exit 1; }
	$(ENGINE) build -t clapet:dev -f Containerfile .

sel4:
	$(MAKE) -C target/microkit BUILD_DIR=$(abspath $(BUILD))/sel4 POLICY=$(abspath $(POLICY))

sel4-run: sel4
	$(MAKE) -C target/microkit BUILD_DIR=$(abspath $(BUILD))/sel4 POLICY=$(abspath $(POLICY)) run

sel4-test:
	$(PYTHON) tests/sel4_check.py $(MICROKIT_SDK)

clean:
	rm -rf $(BUILD)

.PHONY: all test image sel4 sel4-run sel4-test clean
