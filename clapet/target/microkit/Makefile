# clapet on seL4 (Microkit), demo image for QEMU.
#
#   make BUILD_DIR=... POLICY=... MICROKIT_SDK=/path/to/microkit-sdk
#   make ... run            boot in QEMU
#   make ... PROBE=1 run    sinks try to write their read-only ring
#
# Needs clang, ld.lld and qemu-system-aarch64.

ifeq ($(strip $(MICROKIT_SDK)),)
$(error MICROKIT_SDK must point at an unpacked seL4 Microkit SDK)
endif

MICROKIT_BOARD  ?= qemu_virt_aarch64
MICROKIT_CONFIG ?= debug
BUILD_DIR       ?= ../../build/sel4
POLICY          ?= ../../policy/example.toml
ROOT            := ../..
BOARD_DIR       := $(MICROKIT_SDK)/board/$(MICROKIT_BOARD)/$(MICROKIT_CONFIG)

$(shell mkdir -p $(BUILD_DIR))
$(shell python3 $(ROOT)/tools/sysgen.py $(POLICY) $(BUILD_DIR)/clapet.system $(BUILD_DIR)/layout.mk)
include $(BUILD_DIR)/layout.mk

CC      := clang -target aarch64-none-elf
LD      := ld.lld
BASE    := -nostdlib -ffreestanding -mstrict-align -O2 -g -Werror -I$(ROOT)/core/include
# The core is built with the same strict flags as on Linux.
CORE_CFLAGS := -std=c11 -Wall -Wextra $(BASE)
# Code that includes the SDK headers needs GNU C for their inline assembly.
CFLAGS  := -std=gnu11 -Wall -Wno-unused-function $(BASE) -I$(BOARD_DIR)/include $(if $(PROBE),-DCLAPET_PROBE)
LDFLAGS := -L$(BOARD_DIR)/lib
LIBS    := -lmicrokit -Tmicrokit.ld

CORE    := ring guard chunk sha256
COMMON  := $(addprefix $(BUILD_DIR)/core_,$(addsuffix .o,$(CORE))) $(BUILD_DIR)/policy.o $(BUILD_DIR)/support.o
IMAGES  := $(foreach n,$(INGRESS),$(BUILD_DIR)/source_$(n).elf) $(BUILD_DIR)/guard.elf \
           $(foreach n,$(EGRESS),$(BUILD_DIR)/sink_$(n).elf) $(BUILD_DIR)/audit.elf
IMAGE   := $(BUILD_DIR)/loader.img

all: $(IMAGE)

$(BUILD_DIR)/policy.c: $(POLICY)
	python3 $(ROOT)/tools/policyc.py $(POLICY) $@

$(BUILD_DIR)/policy.o: $(BUILD_DIR)/policy.c
	$(CC) -c $(CORE_CFLAGS) $< -o $@

$(BUILD_DIR)/core_%.o: $(ROOT)/core/src/%.c
	$(CC) -c $(CORE_CFLAGS) $< -o $@

$(BUILD_DIR)/support.o: support.c log.h
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/audit.o: audit.c
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/audit.elf: $(BUILD_DIR)/audit.o $(COMMON)
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/guard_pd.o: guard_pd.c log.h FORCE
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/guard.elf: $(BUILD_DIR)/guard_pd.o $(COMMON)
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# One program per interface: the index is fixed at build time.
index = $(shell echo $(2) | tr ' ' '\n' | grep -n -x $(1) | cut -d: -f1 | awk '{print $$1-1}')

define SOURCE_RULE
$(BUILD_DIR)/source_$(1).elf: source.c $(COMMON) FORCE
	$(CC) -c $(CFLAGS) -DIFACE=$(call index,$(1),$(INGRESS)) source.c -o $(BUILD_DIR)/source_$(1).o
	$(LD) $(LDFLAGS) $(BUILD_DIR)/source_$(1).o $(COMMON) $(LIBS) -o $$@
endef
define SINK_RULE
$(BUILD_DIR)/sink_$(1).elf: sink.c $(COMMON) FORCE
	$(CC) -c $(CFLAGS) -DIFACE=$(call index,$(1),$(EGRESS)) sink.c -o $(BUILD_DIR)/sink_$(1).o
	$(LD) $(LDFLAGS) $(BUILD_DIR)/sink_$(1).o $(COMMON) $(LIBS) -o $$@
endef
$(foreach n,$(INGRESS),$(eval $(call SOURCE_RULE,$(n))))
$(foreach n,$(EGRESS),$(eval $(call SINK_RULE,$(n))))

$(IMAGE): $(IMAGES)
	$(MICROKIT_SDK)/bin/microkit $(BUILD_DIR)/clapet.system --search-path $(BUILD_DIR) \
		--board $(MICROKIT_BOARD) --config $(MICROKIT_CONFIG) -o $(IMAGE) -r $(BUILD_DIR)/report.txt

run: $(IMAGE)
	qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a53 -m size=2G -nographic -net none \
		-serial mon:stdio -device loader,file=$(IMAGE),addr=0x70000000,cpu-num=0

FORCE:
.PHONY: all run FORCE
