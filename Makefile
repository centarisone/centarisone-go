# Code generation for the CentarisOne Go SDK. See README.md for context.

GO ?= go
# oapi-codegen is pinned in tools/go.mod, a separate module, so the generator's dependencies
# never reach SDK consumers through the root go.mod.
OAPI_CODEGEN ?= $(GO) tool -modfile=tools/go.mod oapi-codegen
# `shasum` ships with macOS and the Ubuntu runners; GNU `sha256sum` reads the same file format.
SHASUM ?= shasum -a 256

# The vendored contract. `generate` reads only these files and needs no network.
CONTRACT_DIR := contract
CONTRACT_PATHS := openapi.yaml auth
CHECKSUMS := $(CONTRACT_DIR)/SHA256SUMS
HUB_COMMIT_FILE := $(CONTRACT_DIR)/HUB_COMMIT

# `contract-refresh` source: a hub checkout, and optionally a commit in it.
# Without HUB_REF the checkout's working tree is copied as is.
HUB ?= ../openapi
HUB_REF ?=
# The contract files the hub has now, tracked or new.
ifneq ($(HUB_REF),)
HUB_FILES = git -C "$(HUB)" ls-tree -r --full-tree --name-only "$(HUB_REF)" -- $(CONTRACT_PATHS)
else
HUB_FILES = git -C "$(HUB)" ls-files --cached --others --exclude-standard -- $(CONTRACT_PATHS)
endif

OUT_DIR := internal/generated

.PHONY: generate contract-verify contract-refresh test

# Refuse before writing anything when a vendored file is changed, missing, or not in the checksums.
contract-verify:
	@cd $(CONTRACT_DIR) && $(SHASUM) --check --strict --quiet SHA256SUMS \
		|| { echo "contract: checksum mismatch in $(CHECKSUMS); run 'make contract-refresh' in a reviewed pull request" >&2; exit 1; }
	@cd $(CONTRACT_DIR) && find $(CONTRACT_PATHS) -type f | while read -r f; do \
		grep -q -F -x "$$($(SHASUM) "$$f")" SHA256SUMS || { echo "contract: $(CONTRACT_DIR)/$$f is not in $(CHECKSUMS); remove it, or add it to the hub" >&2; exit 1; }; \
	done

generate: contract-verify
	@mkdir -p $(OUT_DIR)
	$(OAPI_CODEGEN) -config oapi-codegen.yaml $(CONTRACT_DIR)/openapi.yaml
	$(OAPI_CODEGEN) -config oapi-codegen.client.yaml $(CONTRACT_DIR)/openapi.yaml

# Copy the contract from the hub, then rewrite the checksums and the hub commit.
# Commit the result together with the output of `make generate`. A file that the hub no longer
# has stays here, and contract-verify then names it: remove it by hand.
contract-refresh:
	@git -C "$(HUB)" rev-parse --git-dir >/dev/null 2>&1 || { echo "contract-refresh: $(HUB) is not a git checkout of the hub" >&2; exit 1; }
	@for path in $(CONTRACT_PATHS); do \
		$(HUB_FILES) | grep -q -e "^$$path$$" -e "^$$path/" || { echo "contract-refresh: the hub has no $$path" >&2; exit 1; }; \
	done
	@set -e; for f in $$($(HUB_FILES)); do \
		mkdir -p "$(CONTRACT_DIR)/$$(dirname "$$f")"; \
		if [ -n "$(HUB_REF)" ]; then \
			git -C "$(HUB)" show "$(HUB_REF):$$f" > "$(CONTRACT_DIR)/$$f"; \
		else cp "$(HUB)/$$f" "$(CONTRACT_DIR)/$$f"; fi; \
	done
	@set -e; ref="$(HUB_REF)"; commit=$$(git -C "$(HUB)" rev-parse "$${ref:-HEAD}"); \
		if [ -z "$$ref" ] && [ -n "$$(git -C "$(HUB)" status --porcelain -- $(CONTRACT_PATHS))" ]; then commit="$$commit-dirty"; fi; \
		echo "$$commit" > $(HUB_COMMIT_FILE)
	@files=$$($(HUB_FILES) | LC_ALL=C sort); cd $(CONTRACT_DIR) && $(SHASUM) $$files > SHA256SUMS
	@$(MAKE) --no-print-directory contract-verify
	@echo "contract: vendored from $(HUB) at $$(cat $(HUB_COMMIT_FILE))"

test:
	$(GO) test ./...
