
# BEGIN: lint-install .
# http://github.com/codeGROOVE-dev/lint-install

.PHONY: lint
lint: _lint

LINT_ARCH := $(shell uname -m)
LINT_OS := $(shell uname)
LINT_OS_LOWER := $(shell echo $(LINT_OS) | tr '[:upper:]' '[:lower:]')
LINT_ROOT := $(shell dirname $(realpath $(firstword $(MAKEFILE_LIST))))

# shellcheck and hadolint lack arm64 native binaries: rely on x86-64 emulation
ifeq ($(LINT_OS),Darwin)
	ifeq ($(LINT_ARCH),arm64)
		LINT_ARCH=x86_64
	endif
endif

LINTERS :=
FIXERS :=

SHELLCHECK_VERSION ?= v0.11.0
SHELLCHECK_BIN := $(LINT_ROOT)/out/linters/shellcheck-$(SHELLCHECK_VERSION)-$(LINT_ARCH)
$(SHELLCHECK_BIN):
	mkdir -p $(LINT_ROOT)/out/linters
	curl -sSfL -o $@.tar.xz https://github.com/koalaman/shellcheck/releases/download/$(SHELLCHECK_VERSION)/shellcheck-$(SHELLCHECK_VERSION).$(LINT_OS_LOWER).$(LINT_ARCH).tar.xz \
		|| echo "Unable to fetch shellcheck for $(LINT_OS)/$(LINT_ARCH): falling back to locally install"
	test -f $@.tar.xz \
		&& tar -C $(LINT_ROOT)/out/linters -xJf $@.tar.xz \
		&& mv $(LINT_ROOT)/out/linters/shellcheck-$(SHELLCHECK_VERSION)/shellcheck $@ \
		|| printf "#!/usr/bin/env shellcheck\n" > $@
	chmod u+x $@

LINTERS += shellcheck-lint
shellcheck-lint: $(SHELLCHECK_BIN)
	$(SHELLCHECK_BIN) $(shell find . -name "*.sh")

FIXERS += shellcheck-fix
shellcheck-fix: $(SHELLCHECK_BIN)
	$(SHELLCHECK_BIN) $(shell find . -name "*.sh") -f diff | { read -t 1 line || exit 0; { echo "$$line" && cat; } | git apply -p2; }

GOLANGCI_LINT_CONFIG := $(LINT_ROOT)/.golangci.yml
GOLANGCI_LINT_VERSION ?= v2.15.0
GOLANGCI_LINT_BIN := $(LINT_ROOT)/out/linters/golangci-lint-$(GOLANGCI_LINT_VERSION)-$(LINT_ARCH)
$(GOLANGCI_LINT_BIN):
	mkdir -p $(LINT_ROOT)/out/linters
	rm -rf $(LINT_ROOT)/out/linters/golangci-lint-*
	curl -sSfL https://golangci-lint.run/install.sh | sh -s -- -b $(LINT_ROOT)/out/linters $(GOLANGCI_LINT_VERSION)
	mv $(LINT_ROOT)/out/linters/golangci-lint $@

LINTERS += golangci-lint-lint
golangci-lint-lint: $(GOLANGCI_LINT_BIN)
	@exit_code=0; \
	for gomod in $$(find . -name go.mod); do \
		(cd "$$(dirname "$$gomod")" && "$(GOLANGCI_LINT_BIN)" run -c "$(GOLANGCI_LINT_CONFIG)") || exit_code=1; \
	done; \
	exit $$exit_code

FIXERS += golangci-lint-fix
golangci-lint-fix: $(GOLANGCI_LINT_BIN)
	@exit_code=0; \
	for gomod in $$(find . -name go.mod); do \
		(cd "$$(dirname "$$gomod")" && "$(GOLANGCI_LINT_BIN)" run -c "$(GOLANGCI_LINT_CONFIG)" --fix) || true; \
	done; \
	exit $$exit_code

YAMLLINT_VERSION ?= 1.37.1
YAMLLINT_ROOT := $(LINT_ROOT)/out/linters/yamllint-$(YAMLLINT_VERSION)
YAMLLINT_BIN := $(YAMLLINT_ROOT)/dist/bin/yamllint
$(YAMLLINT_BIN):
	mkdir -p $(LINT_ROOT)/out/linters
	rm -rf $(LINT_ROOT)/out/linters/yamllint-*
	python3 -m pip install --target $(YAMLLINT_ROOT)/dist yamllint==$(YAMLLINT_VERSION)

LINTERS += yamllint-lint
yamllint-lint: $(YAMLLINT_BIN)
	PYTHONPATH=$(YAMLLINT_ROOT)/dist $(YAMLLINT_ROOT)/dist/bin/yamllint .

.PHONY: _lint $(LINTERS)
_lint:
	@exit_code=0; \
	for target in $(LINTERS); do \
		$(MAKE) $$target || exit_code=1; \
	done; \
	exit $$exit_code

.PHONY: fix $(FIXERS)
fix:
	@exit_code=0; \
	for target in $(FIXERS); do \
		$(MAKE) $$target || exit_code=1; \
	done; \
	exit $$exit_code

# END: lint-install .

ROTATE ?= 80h
DEPLOY_PORT = $(or $(PORT),22)
RUN_PORT = $(or $(PORT),2222)
TELNET_PORT ?=
WEB_PORT ?=
WEB_TLS_PORT ?=
PG_PORT ?=
REDIS_PORT ?=
STYX_PORT ?=
WEB_PORTS ?=
RUN_PORT_FLAGS = $(if $(TELNET_PORT),--telnet-port="$(TELNET_PORT)",) \
	$(if $(WEB_PORT),--web-port="$(WEB_PORT)",) \
	$(if $(WEB_TLS_PORT),--web-tls-port="$(WEB_TLS_PORT)",) \
	$(if $(PG_PORT),--pg-port="$(PG_PORT)",) \
	$(if $(REDIS_PORT),--redis-port="$(REDIS_PORT)",) \
	$(if $(STYX_PORT),--styx-port="$(STYX_PORT)",) \
	$(if $(WEB_PORTS),--web-ports="$(WEB_PORTS)",)
DEPLOY_NTFY_TOPIC = $(if $(filter undefined,$(origin NTFY_TOPIC)),confusshion,$(NTFY_TOPIC))
DEPLOY_ENV = HOST="$(HOST)" PORT="$(DEPLOY_PORT)" TELNET_PORT="$(TELNET_PORT)" \
	WEB_PORT="$(WEB_PORT)" WEB_TLS_PORT="$(WEB_TLS_PORT)" PG_PORT="$(PG_PORT)" REDIS_PORT="$(REDIS_PORT)" STYX_PORT="$(STYX_PORT)" \
	$(if $(filter-out undefined,$(origin WEB_EXTRA_PORTS)),WEB_EXTRA_PORTS="$(WEB_EXTRA_PORTS)",) \
	LISTEN="$(LISTEN)" HTTP_HOST="$(HTTP_HOST)" HTTP_PORT="$(HTTP_PORT)" \
	ISO_URL="$(ISO_URL)" NTFY_TOPIC="$(NTFY_TOPIC)" SUDO="$(SUDO)"
LISTEN ?=
HTTP_HOST ?= 127.0.0.1
HTTP_PORT ?= 18080
HOSTNAME_SOLARIS ?= sparky-t4
HOSTNAME_DEBIAN_RISCV ?= rv64-01
HOSTNAME_HAIKU ?= shredder
HOSTNAME_OPENBSD_ARM64 ?= puffy-arm64
HOSTNAME_FREEBSD_AMD64 ?= beastie-01
HOSTNAME_UBUNTU_AMD64 ?= ml-node-01
HOSTNAME_OPENWRT ?= OpenWrt
HOSTNAME_WINDOWS11 ?= WORKSTATION-01
HOSTNAME_WINDOWS_XP ?= OFFICE-XP01
HOSTNAME_WINDOWS_SERVER_2022 ?= APP-SRV01
HOSTNAME_WINDOWS_SERVER_2025 ?= WEB-DC02
HOSTNAME_WINDOWS_311 ?= WORKGRP-486
HOSTNAME_WINDOWS_95 ?= DESKTOP-95
HOSTNAME_WINDOWS_NT_351 ?= NT351-SRV01
HOSTNAME_WINDOWS_NT_40 ?= NT4-PDC01
HOSTNAME_FEDORA ?= fedora-srv-01
HOSTNAME_OPENEULER_LOONGARCH ?= loong-srv-01
HOSTNAME_OPENSUSE_LEAP ?= nbg-suse-01
HOSTNAME_ALMALINUX_UA ?= kyiv-alma-01
HOSTNAME_ASTRA_LINUX ?= msk-astra-01
HOSTNAME_REDSTAR ?= kaesong-srv01
HOSTNAME_NETBSD_VAX ?= vaxstation-01
HOSTNAME_AIX ?= p9-lpar01
HOSTNAME_PLAN9 ?= glenda
HOSTNAME_INFERNO ?= virgil
HOSTNAME_OPENVMS ?= VMSNODE
HOSTNAME_ULTRIX ?= ds5000-01
HOSTNAME_ARCAOS ?= warpgw01
ISO_URL ?=
DB ?= out/solaris.db
DEBIAN_RISCV_DB ?= out/debian-riscv.db
HAIKU_DB ?= out/haiku.db
OPENBSD_ARM64_DB ?= out/openbsd-arm64.db
FREEBSD_AMD64_DB ?= out/freebsd-amd64.db
UBUNTU_AMD64_DB ?= out/ubuntu-amd64.db
OPENWRT_DB ?= out/openwrt.db
WINDOWS11_DB ?= out/windows11.db
WINDOWS_XP_DB ?= out/windows-xp.db
WINDOWS_SERVER_2022_DB ?= out/windows-server-2022.db
WINDOWS_SERVER_2025_DB ?= out/windows-server-2025.db
WINDOWS_311_DB ?= out/windows-311.db
WINDOWS_95_DB ?= out/windows-95.db
WINDOWS_NT_351_DB ?= out/windows-nt-351.db
WINDOWS_NT_40_DB ?= out/windows-nt-40.db
FEDORA_DB ?= out/fedora.db
OPENEULER_LOONGARCH_DB ?= out/openeuler-loongarch.db
OPENSUSE_LEAP_DB ?= out/opensuse-leap.db
ALMALINUX_UA_DB ?= out/almalinux-ua.db
ASTRA_LINUX_DB ?= out/astra-linux.db
REDSTAR_DB ?= out/redstar.db
NETBSD_VAX_DB ?= out/netbsd-vax.db
AIX_DB ?= out/aix.db
PLAN9_DB ?= out/plan9.db
INFERNO_DB ?= out/inferno.db
OPENVMS_DB ?= out/openvms.db
ULTRIX_DB ?= out/ultrix.db
ARCAOS_DB ?= out/arcaos.db
MASTER_DB ?= out/master.db
MASTER_HOST ?= 127.0.0.1
MASTER_PORT ?= 8090
PUBLIC_URL ?= https://bots.atomdrift.org
SITE_TITLE ?=
BUILD ?= build
RUN ?= bots
HOST_KEY ?=
LOCAL_BASE = $(if $(wildcard base/base.mounts),--base=base/base.mounts,)
LOCAL_DEBIAN_RISCV_BASE = $(if $(wildcard base-debian-riscv/base.mounts),--base=base-debian-riscv/base.mounts,)
LOCAL_HAIKU_BASE = $(if $(wildcard base-haiku/base.mounts),--base=base-haiku/base.mounts,)
LOCAL_OPENBSD_ARM64_BASE = $(if $(wildcard base-openbsd-arm64/base.mounts),--base=base-openbsd-arm64/base.mounts,)
LOCAL_FREEBSD_AMD64_BASE = $(if $(wildcard base-freebsd-amd64/base.mounts),--base=base-freebsd-amd64/base.mounts,)
LOCAL_UBUNTU_AMD64_BASE = $(if $(wildcard base-ubuntu-amd64/base.mounts),--base=base-ubuntu-amd64/base.mounts,)
LOCAL_OPENWRT_BASE = $(if $(wildcard base-openwrt/base.mounts),--base=base-openwrt/base.mounts,)
LOCAL_FEDORA_BASE = $(if $(wildcard base-fedora/base.mounts),--base=base-fedora/base.mounts,)
LOCAL_OPENEULER_LOONGARCH_BASE = $(if $(wildcard base-openeuler-loongarch/base.mounts),--base=base-openeuler-loongarch/base.mounts,)
LOCAL_OPENSUSE_LEAP_BASE = $(if $(wildcard base-opensuse-leap/base.mounts),--base=base-opensuse-leap/base.mounts,)
LOCAL_ALMALINUX_UA_BASE = $(if $(wildcard base-almalinux-ua/base.mounts),--base=base-almalinux-ua/base.mounts,)
LOCAL_NETBSD_VAX_BASE = $(if $(wildcard base-netbsd-vax/base.mounts),--base=base-netbsd-vax/base.mounts,)
LOCAL_PLAN9_BASE = $(if $(wildcard base-plan9/base.mounts),--base=base-plan9/base.mounts,)
LOCAL_INFERNO_BASE = $(if $(wildcard base-inferno/base.mounts),--base=base-inferno/base.mounts,)
LOCAL_REDSTAR_BASE = $(if $(wildcard base-redstar/base.mounts),--base=base-redstar/base.mounts,)

.PHONY: run
run:
	@mkdir -p out
	GOTOOLCHAIN=auto go run . \
		--dist=random \
		--rotate="$(ROTATE)" \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		$(RUN_PORT_FLAGS) \
		--db="out/confusshion.db" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-solaris
run-solaris:
	@mkdir -p "$(dir $(DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=solaris11 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_SOLARIS)" \
		--db="$(DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-debian-riscv
run-debian-riscv:
	@mkdir -p "$(dir $(DEBIAN_RISCV_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=debian-riscv \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_DEBIAN_RISCV)" \
		--db="$(DEBIAN_RISCV_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_DEBIAN_RISCV_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-haiku
run-haiku:
	@mkdir -p "$(dir $(HAIKU_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=haiku \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_HAIKU)" \
		--db="$(HAIKU_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_HAIKU_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-openbsd-arm64
run-openbsd-arm64:
	@mkdir -p "$(dir $(OPENBSD_ARM64_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=openbsd-arm64 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_OPENBSD_ARM64)" \
		--db="$(OPENBSD_ARM64_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_OPENBSD_ARM64_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-freebsd-amd64
run-freebsd-amd64:
	@mkdir -p "$(dir $(FREEBSD_AMD64_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=freebsd-amd64 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_FREEBSD_AMD64)" \
		--db="$(FREEBSD_AMD64_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_FREEBSD_AMD64_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-ubuntu-amd64
run-ubuntu-amd64:
	@mkdir -p "$(dir $(UBUNTU_AMD64_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=ubuntu-amd64 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_UBUNTU_AMD64)" \
		--db="$(UBUNTU_AMD64_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_UBUNTU_AMD64_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-openwrt
run-openwrt:
	@mkdir -p "$(dir $(OPENWRT_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=openwrt \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_OPENWRT)" \
		--db="$(OPENWRT_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(LOCAL_OPENWRT_BASE) \
		$(if $(ISO_URL),--iso-url="$(ISO_URL)",) \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows11
run-windows11:
	@mkdir -p "$(dir $(WINDOWS11_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows11 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS11)" \
		--db="$(WINDOWS11_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-xp
run-windows-xp:
	@mkdir -p "$(dir $(WINDOWS_XP_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-xp \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_XP)" \
		--db="$(WINDOWS_XP_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-server-2022
run-windows-server-2022:
	@mkdir -p "$(dir $(WINDOWS_SERVER_2022_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-server-2022 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_SERVER_2022)" \
		--db="$(WINDOWS_SERVER_2022_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-server-2025
run-windows-server-2025:
	@mkdir -p "$(dir $(WINDOWS_SERVER_2025_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-server-2025 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_SERVER_2025)" \
		--db="$(WINDOWS_SERVER_2025_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-311
run-windows-311:
	@mkdir -p "$(dir $(WINDOWS_311_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-311 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_311)" \
		--db="$(WINDOWS_311_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-95
run-windows-95:
	@mkdir -p "$(dir $(WINDOWS_95_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-95 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_95)" \
		--db="$(WINDOWS_95_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-nt-351
run-windows-nt-351:
	@mkdir -p "$(dir $(WINDOWS_NT_351_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-nt-351 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_NT_351)" \
		--db="$(WINDOWS_NT_351_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-windows-nt-40
run-windows-nt-40:
	@mkdir -p "$(dir $(WINDOWS_NT_40_DB))"
	GOTOOLCHAIN=auto go run . \
		--dist=windows-nt-40 \
		--listen="$(LISTEN)" \
		--port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WINDOWS_NT_40)" \
		--db="$(WINDOWS_NT_40_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) \
		--http-host="$(HTTP_HOST)" \
		--http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) \
		$(ARGS)

.PHONY: run-fedora
run-fedora:
	@mkdir -p "$(dir $(FEDORA_DB))"
	GOTOOLCHAIN=auto go run . --dist=fedora --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_FEDORA)" --db="$(FEDORA_DB)" $(LOCAL_FEDORA_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-openeuler-loongarch
run-openeuler-loongarch:
	@mkdir -p "$(dir $(OPENEULER_LOONGARCH_DB))"
	GOTOOLCHAIN=auto go run . --dist=openeuler-loongarch --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_OPENEULER_LOONGARCH)" --db="$(OPENEULER_LOONGARCH_DB)" $(LOCAL_OPENEULER_LOONGARCH_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-opensuse-leap
run-opensuse-leap:
	@mkdir -p "$(dir $(OPENSUSE_LEAP_DB))"
	GOTOOLCHAIN=auto go run . --dist=opensuse-leap --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_OPENSUSE_LEAP)" --db="$(OPENSUSE_LEAP_DB)" $(LOCAL_OPENSUSE_LEAP_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-almalinux-ua
run-almalinux-ua:
	@mkdir -p "$(dir $(ALMALINUX_UA_DB))"
	GOTOOLCHAIN=auto go run . --dist=almalinux-ua --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_ALMALINUX_UA)" --db="$(ALMALINUX_UA_DB)" $(LOCAL_ALMALINUX_UA_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-astra-linux
run-astra-linux:
	@mkdir -p "$(dir $(ASTRA_LINUX_DB))"
	GOTOOLCHAIN=auto go run . --dist=astra-linux --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_ASTRA_LINUX)" --db="$(ASTRA_LINUX_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)

.PHONY: run-redstar
run-redstar:
	@mkdir -p "$(dir $(REDSTAR_DB))"
	GOTOOLCHAIN=auto go run . --dist=redstar --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_REDSTAR)" --db="$(REDSTAR_DB)" $(LOCAL_REDSTAR_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-netbsd-vax
run-netbsd-vax:
	@mkdir -p "$(dir $(NETBSD_VAX_DB))"
	GOTOOLCHAIN=auto go run . --dist=netbsd-vax --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_NETBSD_VAX)" --db="$(NETBSD_VAX_DB)" $(LOCAL_NETBSD_VAX_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-aix
run-aix:
	@mkdir -p "$(dir $(AIX_DB))"
	GOTOOLCHAIN=auto go run . --dist=aix --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_AIX)" --db="$(AIX_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)

.PHONY: run-plan9
run-plan9:
	@mkdir -p "$(dir $(PLAN9_DB))"
	GOTOOLCHAIN=auto go run . --dist=plan9 --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_PLAN9)" --db="$(PLAN9_DB)" $(LOCAL_PLAN9_BASE) \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(if $(ISO_URL),--iso-url="$(ISO_URL)",) $(ARGS)

.PHONY: run-inferno
run-inferno:
	@mkdir -p "$(dir $(INFERNO_DB))"
	GOTOOLCHAIN=auto go run . --dist=inferno --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_INFERNO)" --db="$(INFERNO_DB)" $(LOCAL_INFERNO_BASE) \
		--styx-port="$(or $(STYX_PORT),6666)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)

.PHONY: run-openvms
run-openvms:
	@mkdir -p "$(dir $(OPENVMS_DB))"
	GOTOOLCHAIN=auto go run . --dist=openvms --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_OPENVMS)" --db="$(OPENVMS_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)

.PHONY: run-ultrix
run-ultrix:
	@mkdir -p "$(dir $(ULTRIX_DB))"
	GOTOOLCHAIN=auto go run . --dist=ultrix --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_ULTRIX)" --db="$(ULTRIX_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)

.PHONY: run-arcaos
run-arcaos:
	@mkdir -p "$(dir $(ARCAOS_DB))"
	GOTOOLCHAIN=auto go run . --dist=arcaos --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_ARCAOS)" --db="$(ARCAOS_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)

.PHONY: deploy
deploy:
	$(DEPLOY_ENV) ROTATE="$(ROTATE)" RANDOM_DEPLOY=0 ./hacks/deploy.sh

.PHONY: deploy-random
deploy-random:
	$(DEPLOY_ENV) ROTATE="$(ROTATE)" RANDOM_DEPLOY=1 ./hacks/deploy.sh

.PHONY: deploy-linux
deploy-linux:
	$(DEPLOY_ENV) ROTATE="$(ROTATE)" LINUX_DEPLOY=1 ./hacks/deploy.sh

.PHONY: deploy-windows
deploy-windows:
	$(DEPLOY_ENV) ROTATE="$(ROTATE)" WINDOWS_DEPLOY=1 ./hacks/deploy.sh

.PHONY: deploy-solaris
deploy-solaris:
	$(DEPLOY_ENV) HOSTNAME_SOLARIS="$(HOSTNAME_SOLARIS)" ./hacks/deploy-solaris.sh

.PHONY: deploy-debian-riscv
deploy-debian-riscv:
	$(DEPLOY_ENV) HOSTNAME_DEBIAN_RISCV="$(HOSTNAME_DEBIAN_RISCV)" ./hacks/deploy-debian-riscv.sh

.PHONY: deploy-haiku
deploy-haiku:
	$(DEPLOY_ENV) HOSTNAME_HAIKU="$(HOSTNAME_HAIKU)" ./hacks/deploy-haiku.sh

.PHONY: deploy-openbsd-arm64
deploy-openbsd-arm64:
	$(DEPLOY_ENV) HOSTNAME_OPENBSD_ARM64="$(HOSTNAME_OPENBSD_ARM64)" ./hacks/deploy-openbsd-arm64.sh

.PHONY: deploy-freebsd-amd64
deploy-freebsd-amd64:
	$(DEPLOY_ENV) HOSTNAME_FREEBSD_AMD64="$(HOSTNAME_FREEBSD_AMD64)" ./hacks/deploy-freebsd-amd64.sh

.PHONY: deploy-ubuntu-amd64
deploy-ubuntu-amd64:
	$(DEPLOY_ENV) HOSTNAME_UBUNTU_AMD64="$(HOSTNAME_UBUNTU_AMD64)" ./hacks/deploy-ubuntu-amd64.sh

.PHONY: deploy-openwrt
deploy-openwrt:
	$(DEPLOY_ENV) HOSTNAME_OPENWRT="$(HOSTNAME_OPENWRT)" ./hacks/deploy-openwrt.sh

.PHONY: deploy-windows11
deploy-windows11:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS11="$(HOSTNAME_WINDOWS11)" ./hacks/deploy-windows11.sh

.PHONY: deploy-windows-xp
deploy-windows-xp:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_XP="$(HOSTNAME_WINDOWS_XP)" ./hacks/deploy-windows-xp.sh

.PHONY: deploy-windows-server-2022
deploy-windows-server-2022:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_SERVER_2022="$(HOSTNAME_WINDOWS_SERVER_2022)" ./hacks/deploy-windows-server-2022.sh

.PHONY: deploy-windows-server-2025
deploy-windows-server-2025:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_SERVER_2025="$(HOSTNAME_WINDOWS_SERVER_2025)" ./hacks/deploy-windows-server-2025.sh

.PHONY: deploy-windows-311
deploy-windows-311:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_311="$(HOSTNAME_WINDOWS_311)" ./hacks/deploy-windows-311.sh

.PHONY: deploy-windows-95
deploy-windows-95:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_95="$(HOSTNAME_WINDOWS_95)" ./hacks/deploy-windows-95.sh

.PHONY: deploy-windows-nt-351
deploy-windows-nt-351:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_NT_351="$(HOSTNAME_WINDOWS_NT_351)" ./hacks/deploy-windows-nt-351.sh

.PHONY: deploy-windows-nt-40
deploy-windows-nt-40:
	$(DEPLOY_ENV) HOSTNAME_WINDOWS_NT_40="$(HOSTNAME_WINDOWS_NT_40)" ./hacks/deploy-windows-nt-40.sh

.PHONY: deploy-fedora
deploy-fedora:
	$(DEPLOY_ENV) HOSTNAME_FEDORA="$(HOSTNAME_FEDORA)" ./hacks/deploy-fedora.sh

.PHONY: deploy-openeuler-loongarch
deploy-openeuler-loongarch:
	$(DEPLOY_ENV) HOSTNAME_OPENEULER_LOONGARCH="$(HOSTNAME_OPENEULER_LOONGARCH)" ./hacks/deploy-openeuler-loongarch.sh

.PHONY: deploy-opensuse-leap
deploy-opensuse-leap:
	$(DEPLOY_ENV) HOSTNAME_OPENSUSE_LEAP="$(HOSTNAME_OPENSUSE_LEAP)" ./hacks/deploy-opensuse-leap.sh

.PHONY: deploy-almalinux-ua
deploy-almalinux-ua:
	$(DEPLOY_ENV) HOSTNAME_ALMALINUX_UA="$(HOSTNAME_ALMALINUX_UA)" ./hacks/deploy-almalinux-ua.sh

.PHONY: deploy-astra-linux
deploy-astra-linux:
	$(DEPLOY_ENV) HOSTNAME_ASTRA_LINUX="$(HOSTNAME_ASTRA_LINUX)" ./hacks/deploy-astra-linux.sh

.PHONY: deploy-redstar
deploy-redstar:
	$(DEPLOY_ENV) HOSTNAME_REDSTAR="$(HOSTNAME_REDSTAR)" ./hacks/deploy-redstar.sh

.PHONY: deploy-netbsd-vax
deploy-netbsd-vax:
	$(DEPLOY_ENV) HOSTNAME_NETBSD_VAX="$(HOSTNAME_NETBSD_VAX)" ./hacks/deploy-netbsd-vax.sh

.PHONY: deploy-aix
deploy-aix:
	$(DEPLOY_ENV) HOSTNAME_AIX="$(HOSTNAME_AIX)" ./hacks/deploy-aix.sh

.PHONY: deploy-plan9
deploy-plan9:
	$(DEPLOY_ENV) HOSTNAME_PLAN9="$(HOSTNAME_PLAN9)" ./hacks/deploy-plan9.sh

.PHONY: deploy-inferno
deploy-inferno:
	$(DEPLOY_ENV) HOSTNAME_INFERNO="$(HOSTNAME_INFERNO)" ./hacks/deploy-inferno.sh

.PHONY: deploy-openvms
deploy-openvms:
	$(DEPLOY_ENV) HOSTNAME_OPENVMS="$(HOSTNAME_OPENVMS)" ./hacks/deploy-openvms.sh

.PHONY: deploy-ultrix
deploy-ultrix:
	$(DEPLOY_ENV) HOSTNAME_ULTRIX="$(HOSTNAME_ULTRIX)" ./hacks/deploy-ultrix.sh

.PHONY: deploy-arcaos
deploy-arcaos:
	$(DEPLOY_ENV) HOSTNAME_ARCAOS="$(HOSTNAME_ARCAOS)" ./hacks/deploy-arcaos.sh

.PHONY: build-master
build-master:
	@mkdir -p out
	GOTOOLCHAIN=auto CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o out/confusshion-master ./cmd/master

.PHONY: run-master
run-master:
	@mkdir -p "$(dir $(MASTER_DB))"
	GOTOOLCHAIN=auto go run ./cmd/master \
		--listen="$(MASTER_HOST):$(MASTER_PORT)" \
		--db="$(MASTER_DB)" \
		--public-url="$(PUBLIC_URL)" \
		--site-title="$(SITE_TITLE)" \
		--allow-unauth-ingest \
		$(ARGS)

.PHONY: deploy-master-freebsd
deploy-master-freebsd:
	BOTS_LISTEN="$(or $(BOTS_LISTEN),:$(MASTER_PORT))" \
	PUBLIC_URL="$(PUBLIC_URL)" \
	SITE_TITLE="$(SITE_TITLE)" \
	NTFY_TOPIC="$(DEPLOY_NTFY_TOPIC)" \
	./hacks/rollout-bastille-master.sh "$(BUILD)" "$(RUN)"

.PHONY: deploy-master
deploy-master:
	@if [ -z "$(HOST)" ] && [ "$$(uname -s)" = "FreeBSD" ]; then \
		BOTS_LISTEN="$(or $(BOTS_LISTEN),:$(MASTER_PORT))" \
		PUBLIC_URL="$(PUBLIC_URL)" \
		SITE_TITLE="$(SITE_TITLE)" \
		NTFY_TOPIC="$(DEPLOY_NTFY_TOPIC)" \
		./hacks/rollout-bastille-master.sh "$(BUILD)" "$(RUN)"; \
	else \
		HOST="$(HOST)" \
		MASTER_HOST="$(MASTER_HOST)" \
		MASTER_PORT="$(MASTER_PORT)" \
		PUBLIC_URL="$(PUBLIC_URL)" \
		SITE_TITLE="$(SITE_TITLE)" \
		NTFY_TOPIC="$(DEPLOY_NTFY_TOPIC)" \
		SUDO="$(SUDO)" \
		./hacks/deploy-master.sh; \
	fi

.PHONY: rollout rollout-random rollout-linux rollout-windows rollout-master
# Re-roll only workers; the master keeps its current deployment.
rollout-random: override PHASES := honeypots
rollout-random: override DEPLOY_TARGET := deploy-random
rollout-random: rollout

# Re-roll workers onto a Linux distro. Later rotation stays in that set.
rollout-linux: override PHASES := honeypots
rollout-linux: override DEPLOY_TARGET := deploy-linux
rollout-linux: rollout

# Re-roll workers onto a Windows flavor. Later rotation stays in that set.
rollout-windows: override PHASES := honeypots
rollout-windows: override DEPLOY_TARGET := deploy-windows
rollout-windows: rollout

# Redeploy only the master (first line of NODES_FILE); honeypots are untouched.
rollout-master: override PHASES := master
rollout-master: rollout

rollout:
	@NODES_FILE="$(NODES_FILE)" \
	REPO="$(REPO)" \
	HOSTS="$(HOSTS)" \
	SKIP="$(SKIP)" \
	PHASES="$(PHASES)" \
	BATCH="$(BATCH)" \
	TIMEOUT="$(TIMEOUT)" \
	DEPLOY_TARGET="$(DEPLOY_TARGET)" \
	BEAMLINE_TOKEN_FILE="$(BEAMLINE_TOKEN_FILE)" \
	DRY_RUN="$(DRY_RUN)" \
	TRACE="$(TRACE)" \
	./hacks/rollout.sh

# Native Apple, NeXT, and SGI workstation personalities.

HOSTNAME_MACOS ?= studio-mini
MACOS_DB ?= out/macos.db
.PHONY: run-macos deploy-macos
run-macos:
	@mkdir -p "$(dir $(MACOS_DB))"
	GOTOOLCHAIN=auto go run . --dist=macos --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_MACOS)" --db="$(MACOS_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-macos:
	$(DEPLOY_ENV) HOSTNAME_MACOS="$(HOSTNAME_MACOS)" ./hacks/deploy-macos.sh

HOSTNAME_RHAPSODY ?= yellowbox
RHAPSODY_DB ?= out/rhapsody.db
.PHONY: run-rhapsody deploy-rhapsody
run-rhapsody:
	@mkdir -p "$(dir $(RHAPSODY_DB))"
	GOTOOLCHAIN=auto go run . --dist=rhapsody --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_RHAPSODY)" --db="$(RHAPSODY_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-rhapsody:
	$(DEPLOY_ENV) HOSTNAME_RHAPSODY="$(HOSTNAME_RHAPSODY)" ./hacks/deploy-rhapsody.sh

HOSTNAME_NEXTSTEP ?= slab
NEXTSTEP_DB ?= out/nextstep.db
.PHONY: run-nextstep deploy-nextstep
run-nextstep:
	@mkdir -p "$(dir $(NEXTSTEP_DB))"
	GOTOOLCHAIN=auto go run . --dist=nextstep --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_NEXTSTEP)" --db="$(NEXTSTEP_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-nextstep:
	$(DEPLOY_ENV) HOSTNAME_NEXTSTEP="$(HOSTNAME_NEXTSTEP)" ./hacks/deploy-nextstep.sh

HOSTNAME_IRIX ?= o2-edit
IRIX_DB ?= out/irix.db
.PHONY: run-irix deploy-irix
run-irix:
	@mkdir -p "$(dir $(IRIX_DB))"
	GOTOOLCHAIN=auto go run . --dist=irix --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_IRIX)" --db="$(IRIX_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-irix:
	$(DEPLOY_ENV) HOSTNAME_IRIX="$(HOSTNAME_IRIX)" ./hacks/deploy-irix.sh

HOSTNAME_UNIXWARE ?= uw7-srv01
UNIXWARE_DB ?= out/unixware.db
.PHONY: run-unixware deploy-unixware
run-unixware:
	@mkdir -p "$(dir $(UNIXWARE_DB))"
	GOTOOLCHAIN=auto go run . --dist=unixware --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_UNIXWARE)" --db="$(UNIXWARE_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-unixware:
	$(DEPLOY_ENV) HOSTNAME_UNIXWARE="$(HOSTNAME_UNIXWARE)" ./hacks/deploy-unixware.sh

HOSTNAME_RASPIOS ?= raspberrypi
RASPIOS_DB ?= out/raspios.db
.PHONY: run-raspios deploy-raspios
run-raspios:
	@mkdir -p "$(dir $(RASPIOS_DB))"
	GOTOOLCHAIN=auto go run . --dist=raspios --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_RASPIOS)" --db="$(RASPIOS_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-raspios:
	$(DEPLOY_ENV) HOSTNAME_RASPIOS="$(HOSTNAME_RASPIOS)" ./hacks/deploy-raspios.sh

HOSTNAME_DRAGONFLYBSD ?= dfly-01
DRAGONFLYBSD_DB ?= out/dragonflybsd.db
.PHONY: run-dragonflybsd deploy-dragonflybsd
run-dragonflybsd:
	@mkdir -p "$(dir $(DRAGONFLYBSD_DB))"
	GOTOOLCHAIN=auto go run . --dist=dragonflybsd --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_DRAGONFLYBSD)" --db="$(DRAGONFLYBSD_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-dragonflybsd:
	$(DEPLOY_ENV) HOSTNAME_DRAGONFLYBSD="$(HOSTNAME_DRAGONFLYBSD)" ./hacks/deploy-dragonflybsd.sh

HOSTNAME_HURD ?= wildebeest
HURD_DB ?= out/hurd.db
.PHONY: run-hurd deploy-hurd
run-hurd:
	@mkdir -p "$(dir $(HURD_DB))"
	GOTOOLCHAIN=auto go run . --dist=hurd --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_HURD)" --db="$(HURD_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-hurd:
	$(DEPLOY_ENV) HOSTNAME_HURD="$(HOSTNAME_HURD)" ./hacks/deploy-hurd.sh

HOSTNAME_DEBIAN_AMD64 ?= gandalf
DEBIAN_AMD64_DB ?= out/debian-amd64.db
.PHONY: run-debian-amd64 deploy-debian-amd64
run-debian-amd64:
	@mkdir -p "$(dir $(DEBIAN_AMD64_DB))"
	GOTOOLCHAIN=auto go run . --dist=debian-amd64 --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_DEBIAN_AMD64)" --db="$(DEBIAN_AMD64_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-debian-amd64:
	$(DEPLOY_ENV) PERSONA=debian-amd64 PERSONA_HOSTNAME="$(HOSTNAME_DEBIAN_AMD64)" ./hacks/deploy-persona.sh

HOSTNAME_ENDEAVOUROS ?= galadriel
ENDEAVOUROS_DB ?= out/endeavouros.db
.PHONY: run-endeavouros deploy-endeavouros
run-endeavouros:
	@mkdir -p "$(dir $(ENDEAVOUROS_DB))"
	GOTOOLCHAIN=auto go run . --dist=endeavouros --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_ENDEAVOUROS)" --db="$(ENDEAVOUROS_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-endeavouros:
	$(DEPLOY_ENV) PERSONA=endeavouros PERSONA_HOSTNAME="$(HOSTNAME_ENDEAVOUROS)" ./hacks/deploy-persona.sh

HOSTNAME_FREEBSD_ARM64 ?= smaug
FREEBSD_ARM64_DB ?= out/freebsd-arm64.db
.PHONY: run-freebsd-arm64 deploy-freebsd-arm64
run-freebsd-arm64:
	@mkdir -p "$(dir $(FREEBSD_ARM64_DB))"
	GOTOOLCHAIN=auto go run . --dist=freebsd-arm64 --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_FREEBSD_ARM64)" --db="$(FREEBSD_ARM64_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-freebsd-arm64:
	$(DEPLOY_ENV) PERSONA=freebsd-arm64 PERSONA_HOSTNAME="$(HOSTNAME_FREEBSD_ARM64)" ./hacks/deploy-persona.sh

HOSTNAME_WOLFI ?= runner
WOLFI_DB ?= out/wolfi.db
.PHONY: run-wolfi deploy-wolfi
run-wolfi:
	@mkdir -p "$(dir $(WOLFI_DB))"
	GOTOOLCHAIN=auto go run . --dist=wolfi --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_WOLFI)" --db="$(WOLFI_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-wolfi:
	$(DEPLOY_ENV) PERSONA=wolfi PERSONA_HOSTNAME="$(HOSTNAME_WOLFI)" ./hacks/deploy-persona.sh

HOSTNAME_NETLINK_GPON ?= GPON-ONU
NETLINK_GPON_DB ?= out/netlink-gpon.db
.PHONY: run-netlink-gpon deploy-netlink-gpon
run-netlink-gpon:
	@mkdir -p "$(dir $(NETLINK_GPON_DB))"
	GOTOOLCHAIN=auto go run . --dist=netlink-gpon --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_NETLINK_GPON)" --db="$(NETLINK_GPON_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-netlink-gpon:
	$(DEPLOY_ENV) PERSONA=netlink-gpon PERSONA_HOSTNAME="$(HOSTNAME_NETLINK_GPON)" ./hacks/deploy-persona.sh

HOSTNAME_HISILICON_DVR ?= hi3520d
HISILICON_DVR_DB ?= out/hisilicon-dvr.db
.PHONY: run-hisilicon-dvr deploy-hisilicon-dvr
run-hisilicon-dvr:
	@mkdir -p "$(dir $(HISILICON_DVR_DB))"
	GOTOOLCHAIN=auto go run . --dist=hisilicon-dvr --listen="$(LISTEN)" --port="$(RUN_PORT)" \
		--hostname="$(HOSTNAME_HISILICON_DVR)" --db="$(HISILICON_DVR_DB)" \
		$(if $(HOST_KEY),--host-key="$(HOST_KEY)",) --http-host="$(HTTP_HOST)" --http-port="$(HTTP_PORT)" \
		$(if $(NTFY_TOPIC),--ntfy-topic="$(NTFY_TOPIC)",) $(ARGS)
deploy-hisilicon-dvr:
	$(DEPLOY_ENV) PERSONA=hisilicon-dvr PERSONA_HOSTNAME="$(HOSTNAME_HISILICON_DVR)" ./hacks/deploy-persona.sh
