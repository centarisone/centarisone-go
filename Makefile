# Code generation for the CentarisOne Go SDK. See README.md for context.

OAPI_CODEGEN ?= oapi-codegen
GO ?= go

# The hub is the single source of truth. `codegen` needs it pushed to GitHub;
# `codegen-local` reads the sibling checkout, so it works offline.
REMOTE_SPEC ?= https://raw.githubusercontent.com/centarisone/openapi/main/openapi.yaml
LOCAL_SPEC ?= ../openapi/openapi.yaml
DOWNLOADED_SPEC ?= .codegen/openapi.yaml

OUT_DIR := internal/generated

.PHONY: codegen codegen-local test

# Download the contract, then generate. A failed download leaves no YAML behind
# and stops the target, so a 404 before `gas push openapi` is visible and safe.
codegen:
	@mkdir -p $(OUT_DIR) $(dir $(DOWNLOADED_SPEC))
	curl --fail --silent --show-error --location "$(REMOTE_SPEC)" --output "$(DOWNLOADED_SPEC).tmp"
	@mv "$(DOWNLOADED_SPEC).tmp" "$(DOWNLOADED_SPEC)"
	$(OAPI_CODEGEN) -config oapi-codegen.yaml "$(DOWNLOADED_SPEC)"
	$(OAPI_CODEGEN) -config oapi-codegen.client.yaml "$(DOWNLOADED_SPEC)"

codegen-local:
	@mkdir -p $(OUT_DIR)
	$(OAPI_CODEGEN) -config oapi-codegen.yaml "$(LOCAL_SPEC)"
	$(OAPI_CODEGEN) -config oapi-codegen.client.yaml "$(LOCAL_SPEC)"

test:
	$(GO) test ./...
