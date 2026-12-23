.PHONY: build dist test test-installer test-dev-release lint install-local install-hooks uninstall-local release-plan

HOOKS_DIR ?= $(HOME)/.trustguard/windsurf-hooks
HOOKS_JSON ?= $(HOME)/.codeium/windsurf/hooks.json
DEVIN_CONFIG ?= $(HOME)/.config/devin/config.json
# HOST selects which agent host to wire: devin (default), cascade or both.
# Devin Local reads the Cascade hooks.json as well, so `both` evaluates every
# event twice on a Devin Local machine — see docs/devin-spike.md.
HOST ?= devin
VERSION ?= dev

build: ## Build the trustguard-windsurf hook binary into ./bin/
	@mkdir -p bin
	go build -buildvcs=false -trimpath -ldflags "-s -w" -o bin/trustguard-windsurf ./cli

dist: ## Cross-compile every release binary into ./dist/ (VERSION=X.Y.Z)
	@scripts/build-dist.sh $(VERSION)

test: ## Run the test suite
	go test -race ./cli/
	sh tests/bootstrap-hook.sh
	@$(MAKE) --no-print-directory test-installer

test-installer: build ## End-to-end test of the hook installer through the bootstrap (needs jq)
	sh tests/installer.sh bin/trustguard-windsurf

test-dev-release: ## Check release planning and the managed Devin Local package in a scratch repo
	python3 -B tests/dev-release.py

lint: ## Vet the sources and check the bootstrap syntax
	go vet ./cli/
	sh -n hooks/trustguard-hook.sh
	sh -n managed/macos/trustguard-hook.sh
	sh -n tests/installer.sh

release-plan: ## Print what the Release workflow would do (mode + version)
	@python3 scripts/release.py plan

# Developer shortcuts around the binary's own installer — the same code an
# endpoint runs through `sh hooks/trustguard-hook.sh install` or
# `trustguard-hook.ps1 -Install`, which need neither make nor Python. They use
# a local build because the installer may be newer than the pinned release.
# install-hooks copies the bootstraps to HOOKS_DIR and merges absolute paths
# into the configs (both hosts run hooks from the workspace root, so relative
# paths would break); the bootstrap downloads the pinned binary on the first
# event.
INSTALL_FLAGS = --hooks-dir "$(HOOKS_DIR)" --cascade-config "$(HOOKS_JSON)" --devin-config "$(DEVIN_CONFIG)" --host $(HOST)

install-hooks: build ## Install the bootstraps and wire the user-level configs
	@bin/trustguard-windsurf install --from hooks $(INSTALL_FLAGS)
	@echo "wired the hooks — reload Devin Desktop so it picks them up"

install-local: build ## Same as install-hooks, and run the local build instead of the pinned release
	@bin/trustguard-windsurf install --from hooks --install-binary $(INSTALL_FLAGS)
	@echo "wired the hooks — reload Devin Desktop so it picks them up"

uninstall-local: build ## Remove the TrustGuard entries, the bootstraps and the installed binaries
	@bin/trustguard-windsurf uninstall --purge $(INSTALL_FLAGS)
	@echo "removed local TrustGuard Windsurf install"
