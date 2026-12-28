# Kai — Makefile. Builds the `kai` binary and libkai.a.
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial

CC      ?= cc
PREFIX  ?= /usr/local
CSTD    ?= -std=c11
WARN     = -Wall -Wextra -Wno-unused-parameter
HARDEN   = -D_FORTIFY_SOURCE=2 -fstack-protector-strong
OPT     ?= -O2
CFLAGS  ?= $(CSTD) $(WARN) $(OPT) $(HARDEN)
CFLAGS  += -Iinclude -Ithird_party/cjson -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE
# libcurl (gateway) and pthreads. On macOS link Apple's libcurl from the SDK
# explicitly, so a Homebrew/static libcurl in /usr/local can't shadow it.
ifeq ($(shell uname -s),Darwin)
SDK     := $(shell xcrun --show-sdk-path 2>/dev/null)
CFLAGS  += -I$(SDK)/usr/include
LDLIBS   = $(SDK)/usr/lib/libcurl.tbd -lpthread -framework Security -framework CoreFoundation
else
LDLIBS   = -lcurl -lpthread -lm
# glibc hides timegm, memmem, flock, futimes under _POSIX_C_SOURCE alone
CFLAGS  += -D_GNU_SOURCE
endif

CORE = src/util.c src/policy.c src/scan.c src/sha256.c src/audit.c \
       src/net.c src/storage.c src/storage_prof.c src/storage_wall.c src/grant.c src/approval_store.c src/proc.c src/shell.c src/gateway.c src/session.c src/agent_rules.c src/envmask.c src/mcp_settings.c src/tool_identity.c third_party/cjson/cJSON.c
APP  = src/main.c src/hooks.c src/install.c src/manage.c src/report.c src/health.c src/storaged.c src/grant_cli.c src/status.c src/demo.c src/stats.c src/activity.c src/hooks_envmask.c

OBJ      = $(CORE:.c=.o) $(APP:.c=.o)
COREOBJ  = $(CORE:.c=.o)

# Tests don't depend on whether Kai is on, off or paused on this Mac (development
# builds only; a test that needs a state writes its own file).
export KAI_TEST_HEARTBEAT ?= /var/empty/kai-no-heartbeat

all: check-no-test-seam kai libkai.a

# Step 3 build guard: the policy test seam (KAI_TEST_DIRECT_POLICY, which skips
# agent-refusal and the pending-hold) must never appear in a shipped build. It
# belongs only to the throwaway tests/cli/kai-test binary built below. manage.c
# also #errors if KAI_PRODUCT_BUILD and the seam are set together.
check-no-test-seam:
	@if grep -rn "KAI_TEST_DIRECT_POLICY" app/macos/*.yml | grep -vE '^\s*[^:]*:[0-9]+:\s*#' >/dev/null 2>&1; then \
	  echo "ERROR: policy test seam present in a product (xcodegen) build config"; exit 1; fi
	@echo "ok: policy test seam is not in any product build config"

kai: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDLIBS)

# 2.0 .env masking: Claude Code's shell commands run through kai-shell ->
# kai-mask (CLAUDE_CODE_SHELL_PREFIX). A dev build honours the test-only
# KAI_TEST_ENV_NAME; build/kai-mask-universal (the release one) doesn't.
kai-mask: $(COREOBJ) src/kai_mask_main.c
	$(CC) $(CFLAGS) -o $@ src/kai_mask_main.c $(COREOBJ) $(LDLIBS)

test-mask: kai kai-mask
	$(CC) $(CFLAGS) -o tests/mask/run_mask_tests tests/mask/run_mask_tests.c $(COREOBJ) $(LDLIBS)
	./tests/mask/run_mask_tests
	sh tests/mask/run_kai_mask_tests.sh ./kai-mask
	sh tests/hooks/run_posttool_mask_tests.sh ./kai ./kai-mask

build/kai-mask-universal:$(CORE) src/kai_mask_main.c include/kai.h src/internal.h src/kai_commit.h
	mkdir -p build
	$(CC) $(CFLAGS) -DKAI_RELEASE -DKAI_PRODUCT_BUILD=1 -arch x86_64 -arch arm64 \
	  -mmacosx-version-min=13.0 -o $@ src/kai_mask_main.c $(CORE) $(LDLIBS)

libkai.a: $(COREOBJ)
	$(AR) rcs $@ $(COREOBJ)

# Traceable build: the commit (with -dirty for uncommitted changes) goes into
# `kai version` and `kai status --json`. Rewritten only when it changes.
src/kai_commit.h: FORCE
	@c=$$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown); \
	 git diff --quiet HEAD -- 2>/dev/null || c="$$c-dirty"; \
	 l="#define KAI_COMMIT \"$$c\""; \
	 [ -f $@ ] && [ "$$(cat $@)" = "$$l" ] || echo "$$l" > $@
FORCE:
src/main.o src/manage.o: src/kai_commit.h
src/policy.o: src/agent_list_gen.h

%.o: %.c include/kai.h src/internal.h
	$(CC) $(CFLAGS) -c -o $@ $<

# Random malformed input against the hook handlers (run after `make asan`
# to catch memory errors)
fuzz: kai
	ASAN_OPTIONS=detect_leaks=0 python3 -I tests/fuzz/fuzz_hooks.py ./kai 3000

# Address/UB sanitizer build used in CI
asan: CFLAGS += -fsanitize=address,undefined -g -O1
asan: clean kai test

# The storage suite exercises the policy-change engine (kai_policy_dispatch in
# manage.c), so it links the app sources too, minus main.c (it has its own).
STORAGE_TEST_SRC = $(CORE) $(filter-out src/main.c,$(APP))

# The test-only binary: a dev build (honours KAI_HOME / KAI_POLICY) with the
# policy seam. Built before every suite that runs it: the storage suite drives
# it, and on a clean checkout (CI) it didn't exist yet when that suite ran.
tests/cli/kai-test: $(CORE) $(APP) include/kai.h src/internal.h src/kai_commit.h
	$(CC) $(CFLAGS) -DKAI_TEST_DIRECT_POLICY -o tests/cli/kai-test $(CORE) $(APP) $(LDLIBS)

# The release gate (CI's one required job, about 2 min): build, unit, storage,
# hook and masking tests. The app-model and release-script tests are
# `make test-app` (CI's app job, when app, source or build files change).
# The slow or environment-bound suites (escape, coverage, corpus, gateway, TLS,
# cli, regress, postinstall) run nightly and on demand: `make test`.
test-gate: kai tests/cli/kai-test
	$(CC) $(CFLAGS) -o tests/preview4_tests tests/preview4_tests.c $(CORE) $(LDLIBS)
	./tests/preview4_tests
	$(CC) $(CFLAGS) -o tests/preview5_tests tests/preview5_tests.c $(CORE) $(LDLIBS)
	./tests/preview5_tests
	$(CC) $(CFLAGS) -o tests/v201_tests tests/v201_tests.c $(CORE) $(LDLIBS)
	./tests/v201_tests
	sh tests/hooks/run_stop_note_tests.sh ./kai
	$(CC) $(CFLAGS) -o tests/run_tests tests/run_tests.c $(CORE) $(LDLIBS)
	./tests/run_tests
	$(CC) $(CFLAGS) -DKAI_RELEASE -o tests/network/release_egress tests/network/release_egress.c $(CORE) $(LDLIBS)
	./tests/network/release_egress
	$(CC) $(CFLAGS) -o tests/storage/run_storage_tests tests/storage/run_storage_tests.c $(STORAGE_TEST_SRC) $(LDLIBS)
	./tests/storage/run_storage_tests
	sh tests/hooks/run_hook_tests.sh ./kai
	sh tests/hooks/run_activity_tests.sh ./kai
	$(MAKE) test-mask
	bash tests/check/run_check_tests.sh "$(CURDIR)/site/dist/check.sh"
	sh tests/release/run_preinstall_tests.sh

# App-model tests (Swift) and the release scripts' tests.
test-app: kai tests/cli/kai-test
	sh tests/app/run_app_tests.sh
	sh tests/release/run_release_env_tests.sh
	sh tests/release/run_sign_tests.sh
	sh tests/release/run_release_guard_tests.sh

test: kai tests/cli/kai-test
	$(CC) $(CFLAGS) -o tests/preview4_tests tests/preview4_tests.c $(CORE) $(LDLIBS)
	./tests/preview4_tests
	$(CC) $(CFLAGS) -o tests/preview5_tests tests/preview5_tests.c $(CORE) $(LDLIBS)
	./tests/preview5_tests
	$(CC) $(CFLAGS) -o tests/v201_tests tests/v201_tests.c $(CORE) $(LDLIBS)
	./tests/v201_tests
	sh tests/hooks/run_stop_note_tests.sh ./kai
	$(CC) $(CFLAGS) -o tests/run_tests tests/run_tests.c $(CORE) $(LDLIBS)
	./tests/run_tests
	$(CC) $(CFLAGS) -DKAI_RELEASE -o tests/network/release_egress tests/network/release_egress.c $(CORE) $(LDLIBS)
	./tests/network/release_egress
	$(CC) $(CFLAGS) -o tests/storage/run_storage_tests tests/storage/run_storage_tests.c $(STORAGE_TEST_SRC) $(LDLIBS)
	./tests/storage/run_storage_tests
	sh tests/hooks/run_hook_tests.sh ./kai
	sh tests/hooks/run_activity_tests.sh ./kai
	sh tests/release/run_postinstall_tests.sh
	sh tests/app/run_app_tests.sh
	sh tests/app/run_llama_smoke.sh
	sh tests/release/run_release_env_tests.sh
	sh tests/release/run_sign_tests.sh
	sh tests/release/run_release_guard_tests.sh
	$(MAKE) test-mask
	# Suites that SET UP policy via `kai policy ...` use a throwaway binary built
	# with the test seam (KAI_TEST_DIRECT_POLICY): the suites run inside the
	# dev's agent tree and set loosening switches, both of which the production
	# refusal + pending-hold (correctly) block. The seam is never in the product
	# or signed build; the refusal and pending-hold are covered by
	# run_storage_tests. Suites that don't touch policy use the real ./kai.
	# (tests/cli/kai-test is a prerequisite of this target, built first.)
	sh tests/cli/run_cli_tests.sh tests/cli/kai-test
	sh tests/gateway/run_gateway_tests.sh tests/cli/kai-test
	sh tests/gateway/run_tls_tests.sh tests/cli/kai-test
	python3 -I tests/corpus/run_corpus.py ./kai
	python3 -I tests/regress/run_regress.py ./kai
	python3 -I tests/coverage/run_coverage.py ./kai
	@if sh tests/hook_writes_ok.sh; then python3 -I tests/escape/run_escape.py ./kai; \
	 else echo "escape suite: skipped - needs a non-agent shell (Files protection blocks agent hook settings)"; fi

# Escape suite: what agents can still get past. Also regenerates docs/ESCAPES.md
# and docs/SECURITY-VALIDATION.md (with the last tests/network/results.json).
escape: kai
	python3 -I tests/escape/run_escape.py ./kai --markdown docs/ESCAPES.md --validation docs/SECURITY-VALIDATION.md

validation: escape

# macOS app (menu bar + network system extension), via XcodeGen + Xcode.
#   make app                  ad-hoc signed; menu bar works, the network wall
#                             can't load (CI, quick local builds)
#   make app-dev KAI_TEAM=..  signed with your Apple team; network wall works
#   make install-app          copy build/Kai.app to /Applications
#   The app's bundle id: the release id by default; `make app` builds a .dev id
#   (it embeds no usable extensions, whose ids must sit under the app's).
#   Whatever the id, only /Applications/Kai.app with the release signature
#   hosts the control service (KaiInstance.isRelease).
export KAI_APP_ID ?= io.github.sameehj.kai
XCODE_FLAGS = -project app/macos/Kai.xcodeproj -scheme Kai -configuration Release \
              -derivedDataPath build/dd
app: kai
	cd app/macos && KAI_APP_ID=io.github.sameehj.kai.dev xcodegen generate --quiet
	xcodebuild $(XCODE_FLAGS) CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual \
	  DEVELOPMENT_TEAM= CODE_SIGN_ENTITLEMENTS= $(XCODE_EXTRA) -quiet build
	rm -rf build/Kai.app && cp -R build/dd/Build/Products/Release/Kai.app build/Kai.app

app-dev: kai
	@test -n "$(KAI_TEAM)" || { echo "set KAI_TEAM to your Apple team ID"; exit 1; }
	cd app/macos && KAI_TEAM=$(KAI_TEAM) xcodegen generate --quiet
	xcodebuild $(XCODE_FLAGS) -allowProvisioningUpdates -allowProvisioningDeviceRegistration DEVELOPMENT_TEAM=$(KAI_TEAM) \
	  $(XCODE_EXTRA) -quiet build
	rm -rf build/Kai.app && cp -R build/dd/Build/Products/Release/Kai.app build/Kai.app

# Build the app AND the Endpoint Security storage extension (needs the ES
# development entitlement on your team). Generates from the storage.yml overlay
# so the normal project, CI and distribution never include it. The extension
# defaults to notify mode (observe/log, never blocks).
app-storage: kai
	@test -n "$(KAI_TEAM)" || { echo "set KAI_TEAM to your Apple team ID"; exit 1; }
	cd app/macos && KAI_TEAM=$(KAI_TEAM) xcodegen generate --quiet --spec storage.yml
	xcodebuild $(XCODE_FLAGS) -allowProvisioningUpdates DEVELOPMENT_TEAM=$(KAI_TEAM) $(XCODE_EXTRA) -quiet build
	xcodebuild -project app/macos/Kai.xcodeproj -scheme KaiStorage -configuration Release \
	  -derivedDataPath build/dd -allowProvisioningUpdates DEVELOPMENT_TEAM=$(KAI_TEAM) $(XCODE_EXTRA) -quiet build
	@echo "Built KaiStorage (mode set by XCODE_EXTRA). See docs/WALLS.md before local activation."

# Build the app WITH the storage extension embedded, install to /Applications,
# and open it, so the storage wall can be activated from the menu. Development
# only (needs the ES dev entitlement); the extension is approved once in
# System Settings. Keep `storage` at log first; switch to block only after.
try-app-storage: kai
	@test -n "$(KAI_TEAM)" || { echo "set KAI_TEAM to your Apple team ID"; exit 1; }
	cd app/macos && KAI_TEAM=$(KAI_TEAM) xcodegen generate --quiet --spec storage.yml
	xcodebuild $(XCODE_FLAGS) -allowProvisioningUpdates DEVELOPMENT_TEAM=$(KAI_TEAM) $(XCODE_EXTRA) -quiet build
	@pkill -x Kai || true
	rm -rf build/Kai.app && cp -R build/dd/Build/Products/Release/Kai.app build/Kai.app
	$(MAKE) install-app
	open /Applications/Kai.app
	@echo "Approve the storage extension in System Settings, keep storage=log, then watch Activity."

# Build signed, install to /Applications, quit any running copy, and open it.
try-app: app-dev
	@pkill -x Kai || true
	$(MAKE) install-app
	open /Applications/Kai.app

# README pictures from the real views and a fixture data set (never live data).
# SCREENSHOT_INTERNET=watch when network blocking wasn't verified for the release.
SCREENSHOT_INTERNET ?= blocklist
screenshots: kai
	sh scripts/screenshots.sh $(SCREENSHOT_INTERNET)

install-app:
	@test -d build/Kai.app || { echo "build it first: make app or make app-dev"; exit 1; }
	rm -rf /Applications/Kai.app
	cp -R build/Kai.app /Applications/Kai.app

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 kai $(DESTDIR)$(PREFIX)/bin/kai

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/kai

clean:
	rm -f $(OBJ) kai libkai.a tests/run_tests tests/network/release_egress tests/storage/run_storage_tests tests/cli/kai-test
	rm -rf build app/macos/Kai.xcodeproj

# A release kai: ignores KAI_HOME / KAI_POLICY. Built from the sources into its
# own file, so dev objects (built without the flag) are never mixed in.
kai-release: src/kai_commit.h
	@mkdir -p build
	$(CC) $(CFLAGS) -DKAI_RELEASE -o build/kai-release $(CORE) $(APP) $(LDLIBS)

# The CLI bundled in Kai.app (Release): Universal (x86_64 + arm64, macOS 13)
# and a release build. Built independently of the host-native objects above:
# compiling the sources in one invocation gives both slices the same macOS 13
# deployment target and never reuses stale single-arch .o files.
build/kai-universal: $(CORE) $(APP) include/kai.h src/internal.h src/kai_commit.h
	mkdir -p build
	$(CC) $(CFLAGS) -DKAI_RELEASE -DKAI_PRODUCT_BUILD=1 -arch x86_64 -arch arm64 \
	  -mmacosx-version-min=13.0 -o $@ $(CORE) $(APP) $(LDLIBS)
	xcrun lipo $@ -verify_arch x86_64 arm64

kai-universal: build/kai-universal

# Step 7: the release package (Kai.app + network extension + CLI), Developer ID
# signed, notarized and stapled; fails on any check. Needs the variables at the
# top of scripts/release/build-preview-pkg.sh. `make release-test` builds the
# unsigned test package.
KAI_VERSION_STR = $(shell sed -n 's/^\#define KAI_VERSION "\(.*\)"/\1/p' include/kai.h)
release:
	sh scripts/release/build-preview-pkg.sh $(KAI_VERSION_STR)
release-test:
	sh scripts/release/build-preview-pkg.sh $(KAI_VERSION_STR) --test

.PHONY: test-gate test-app screenshots FORCE kai-universal kai-release release release-test all asan fuzz test escape validation app app-dev app-storage try-app-storage try-app install-app install uninstall clean
