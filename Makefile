.PHONY: setup check check-protocol check-protocol-minimum check-chars fmt-check build test test-scripts test-examples lint fmt clean

PYTHON ?= python3
CALLPACT_TEST_CORPUS ?= $(APEXE_TEST_CORPUS)
CORPUS ?= $(if $(CALLPACT_TEST_CORPUS),$(CALLPACT_TEST_CORPUS),../cli-permissions/overlays)
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)
RUNTIME_REPORT_DIR ?= $(TARGET_DIR)/runtime-validation
export CALLPACT_RUNTIME_REPORT_DIR := $(abspath $(RUNTIME_REPORT_DIR))

# One-time dev environment setup
setup:
	@echo "Installing apdev-rs..."
	@command -v apdev-rs >/dev/null 2>&1 || cargo install apdev-rs
	@echo "Installing git pre-commit hook..."
	@mkdir -p .git/hooks
	@cp hooks/pre-commit .git/hooks/pre-commit
	@chmod +x .git/hooks/pre-commit
	@echo "Done! Development environment is ready."

# Run all checks (same as pre-commit hook)
check: fmt-check lint check-chars build test test-scripts test-examples

check-protocol: export CALLPACT_MINIMUM_READER := 0
check-protocol-minimum: export CALLPACT_MINIMUM_READER := 1
check-protocol check-protocol-minimum: export CALLPACT_TEST_CORPUS := $(abspath $(CORPUS))
check-protocol check-protocol-minimum: export CALLPACT_REQUIRE_CONFORMANCE := 1
check-protocol check-protocol-minimum:
	cargo test --all-features --locked --lib test_overlay_protocol_conformance
	cargo test --all-features --locked --lib test_corpus_overlays_all_parse
	cargo test --all-features --locked --test it test_unknown_required_capability
	@if [ "$@" = check-protocol ]; then cargo test --all-features --locked --test it scanner_integration::test_reviewed; fi

build:
	cargo build --all-features --examples --locked

check-chars:
	apdev-rs check-chars src/

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test --all-features --locked
	cargo test --all-features --examples --locked

test-scripts:
	$(PYTHON) -m unittest discover -s scripts/tests -v

test-examples: build
	$(PYTHON) scripts/validate_examples.py --callpact "$(TARGET_DIR)/debug/callpact" --corpus "$(CORPUS)" --report "$(RUNTIME_REPORT_DIR)/examples.json"

fmt:
	cargo fmt --all

clean:
	cargo clean
