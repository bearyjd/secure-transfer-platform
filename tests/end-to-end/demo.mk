# make demo, until the root Makefile has the target (docs/requests/T-110.md).
# From the repository's root:
#
#   make -f Makefile -f tests/end-to-end/demo.mk demo
#
# It runs inside the pinned toolchain image, as every check of the root Makefile
# does: no network but loopback, the checkout read-only.

DEMO_TEST := ^TestMilestoneDemo$$

ifneq ($(STP_DEV_CONTAINER),1)

demo: dev-deps
	$(DEV_RUN) make -f Makefile -f tests/end-to-end/demo.mk demo

else

demo: in-image
	go test -race -count=1 -v -run '$(DEMO_TEST)' ./tests/end-to-end/

endif

.PHONY: demo
