.PHONY: all help clean check-urls

# ---- Fedora kernel, systemd-boot EFI stub, busybox ----
# Versions + SHA256 pins live in fedora-deps.mk (GENERATED, GPG-verified); bump them with
#   make update-fedora-deps FCOS=<version> [SYSTEMD=<nvr>] [BUSYBOX=<nvr>]   (target in ../../Makefile).
# The systemd stub provides the EFI stub (linuxx64/aa64.efi.stub, PE-vmlinuz capable on aarch64);
# kernel-modules-core carries the ena (AWS) + gve (GCP) NIC drivers; Fedora's busybox is built static
# against musl. RPMs come from koji's unsigned path (kept permanently; koji prunes the signed copies
# of superseded builds); download-verify-rpm.sh rebuilds each signed RPM with its vendored signature
# header (sigs/), checks the SHA256 pin and GPG-verifies it against $(FEDORA_KEY).
include fedora-deps.mk

FEDORA_KEY := keys/RPM-GPG-KEY-fedora-$(FEDORA_RELEASE)-primary

SYSTEMD_BOOT_RPM_x86_64 := systemd-boot-unsigned-$(SYSTEMD_BOOT_VERSION).x86_64.rpm
SYSTEMD_BOOT_RPM_aarch64 := systemd-boot-unsigned-$(SYSTEMD_BOOT_VERSION).aarch64.rpm
SYSTEMD_BOOT_URL_x86_64 := $(SYSTEMD_BOOT_BASE_URL)/x86_64/$(SYSTEMD_BOOT_RPM_x86_64)
SYSTEMD_BOOT_URL_aarch64 := $(SYSTEMD_BOOT_BASE_URL)/aarch64/$(SYSTEMD_BOOT_RPM_aarch64)

FEDORA_KERNEL_CORE_RPM_x86_64 := kernel-core-$(FEDORA_KERNEL_VERSION).x86_64.rpm
FEDORA_KERNEL_CORE_RPM_aarch64 := kernel-core-$(FEDORA_KERNEL_VERSION).aarch64.rpm
FEDORA_KERNEL_CORE_URL_x86_64 := $(FEDORA_KERNEL_BASE_URL)/x86_64/$(FEDORA_KERNEL_CORE_RPM_x86_64)
FEDORA_KERNEL_CORE_URL_aarch64 := $(FEDORA_KERNEL_BASE_URL)/aarch64/$(FEDORA_KERNEL_CORE_RPM_aarch64)

FEDORA_KERNEL_MODULES_RPM_x86_64 := kernel-modules-core-$(FEDORA_KERNEL_VERSION).x86_64.rpm
FEDORA_KERNEL_MODULES_RPM_aarch64 := kernel-modules-core-$(FEDORA_KERNEL_VERSION).aarch64.rpm
FEDORA_KERNEL_MODULES_URL_x86_64 := $(FEDORA_KERNEL_BASE_URL)/x86_64/$(FEDORA_KERNEL_MODULES_RPM_x86_64)
FEDORA_KERNEL_MODULES_URL_aarch64 := $(FEDORA_KERNEL_BASE_URL)/aarch64/$(FEDORA_KERNEL_MODULES_RPM_aarch64)

BUSYBOX_RPM_x86_64 := busybox-$(BUSYBOX_VERSION).x86_64.rpm
BUSYBOX_RPM_aarch64 := busybox-$(BUSYBOX_VERSION).aarch64.rpm
BUSYBOX_URL_x86_64 := $(BUSYBOX_BASE_URL)/x86_64/$(BUSYBOX_RPM_x86_64)
BUSYBOX_URL_aarch64 := $(BUSYBOX_BASE_URL)/aarch64/$(BUSYBOX_RPM_aarch64)

# cpio exits 0 when no archive member matches (or the match is a symlink: --to-stdout writes
# nothing for it), so an extraction is checked for an empty result.
CHECK_EXTRACTED = test -s $@ || { rm -f $@; echo "$@: nothing extracted from $<" >&2; exit 1; }

ARCHS = x86_64 aarch64
TARGETS = busybox stub.efi kernel-core.rpm kernel-modules-core.rpm

all: $(ARCHS)

x86_64: $(addprefix x86_64/,$(TARGETS))
aarch64: $(addprefix aarch64/,$(TARGETS))

# Download + rebuild signed + SHA256 + GPG-verify Fedora's busybox RPM; extract the static musl binary
x86_64/$(BUSYBOX_RPM_x86_64):
	@./download-verify-rpm.sh "$@" "$(BUSYBOX_SHA256_x86_64)" "$(BUSYBOX_URL_x86_64)" "sigs/$(BUSYBOX_RPM_x86_64).sig" "$(FEDORA_KEY)"

aarch64/$(BUSYBOX_RPM_aarch64):
	@./download-verify-rpm.sh "$@" "$(BUSYBOX_SHA256_aarch64)" "$(BUSYBOX_URL_aarch64)" "sigs/$(BUSYBOX_RPM_aarch64).sig" "$(FEDORA_KEY)"

x86_64/busybox: x86_64/$(BUSYBOX_RPM_x86_64)
	@rpm2cpio $< | cpio -i --quiet --to-stdout ./usr/bin/busybox > $@
	@$(CHECK_EXTRACTED)
	@chmod +x $@

aarch64/busybox: aarch64/$(BUSYBOX_RPM_aarch64)
	@rpm2cpio $< | cpio -i --quiet --to-stdout ./usr/bin/busybox > $@
	@$(CHECK_EXTRACTED)
	@chmod +x $@

# Download + rebuild signed + SHA256 + GPG-verify the systemd-boot-unsigned RPM
x86_64/$(SYSTEMD_BOOT_RPM_x86_64):
	@./download-verify-rpm.sh "$@" "$(SYSTEMD_BOOT_SHA256_x86_64)" "$(SYSTEMD_BOOT_URL_x86_64)" "sigs/$(SYSTEMD_BOOT_RPM_x86_64).sig" "$(FEDORA_KEY)"

aarch64/$(SYSTEMD_BOOT_RPM_aarch64):
	@./download-verify-rpm.sh "$@" "$(SYSTEMD_BOOT_SHA256_aarch64)" "$(SYSTEMD_BOOT_URL_aarch64)" "sigs/$(SYSTEMD_BOOT_RPM_aarch64).sig" "$(FEDORA_KEY)"

# Extract EFI stub from systemd-boot RPM
x86_64/stub.efi: x86_64/$(SYSTEMD_BOOT_RPM_x86_64)
	@mkdir -p x86_64
	@rpm2cpio $< | cpio -i --quiet --to-stdout ./usr/lib/systemd/boot/efi/linuxx64.efi.stub > $@
	@$(CHECK_EXTRACTED)
	@chmod +x $@

aarch64/stub.efi: aarch64/$(SYSTEMD_BOOT_RPM_aarch64)
	@mkdir -p aarch64
	@rpm2cpio $< | cpio -i --quiet --to-stdout ./usr/lib/systemd/boot/efi/linuxaa64.efi.stub > $@
	@$(CHECK_EXTRACTED)
	@chmod +x $@

# Download + rebuild signed + SHA256 + GPG-verify Fedora kernel-core RPMs
x86_64/$(FEDORA_KERNEL_CORE_RPM_x86_64):
	@./download-verify-rpm.sh "$@" "$(FEDORA_KERNEL_CORE_SHA256_x86_64)" "$(FEDORA_KERNEL_CORE_URL_x86_64)" "sigs/$(FEDORA_KERNEL_CORE_RPM_x86_64).sig" "$(FEDORA_KEY)"

x86_64/kernel-core.rpm: x86_64/$(FEDORA_KERNEL_CORE_RPM_x86_64)
	@ln -sf $(notdir $<) $@

aarch64/$(FEDORA_KERNEL_CORE_RPM_aarch64):
	@./download-verify-rpm.sh "$@" "$(FEDORA_KERNEL_CORE_SHA256_aarch64)" "$(FEDORA_KERNEL_CORE_URL_aarch64)" "sigs/$(FEDORA_KERNEL_CORE_RPM_aarch64).sig" "$(FEDORA_KEY)"

aarch64/kernel-core.rpm: aarch64/$(FEDORA_KERNEL_CORE_RPM_aarch64)
	@ln -sf $(notdir $<) $@

# Download + rebuild signed + SHA256 + GPG-verify Fedora kernel-modules-core RPMs (has ena + gve)
x86_64/$(FEDORA_KERNEL_MODULES_RPM_x86_64):
	@./download-verify-rpm.sh "$@" "$(FEDORA_KERNEL_MODULES_SHA256_x86_64)" "$(FEDORA_KERNEL_MODULES_URL_x86_64)" "sigs/$(FEDORA_KERNEL_MODULES_RPM_x86_64).sig" "$(FEDORA_KEY)"

x86_64/kernel-modules-core.rpm: x86_64/$(FEDORA_KERNEL_MODULES_RPM_x86_64)
	@ln -sf $(notdir $<) $@

aarch64/$(FEDORA_KERNEL_MODULES_RPM_aarch64):
	@./download-verify-rpm.sh "$@" "$(FEDORA_KERNEL_MODULES_SHA256_aarch64)" "$(FEDORA_KERNEL_MODULES_URL_aarch64)" "sigs/$(FEDORA_KERNEL_MODULES_RPM_aarch64).sig" "$(FEDORA_KEY)"

aarch64/kernel-modules-core.rpm: aarch64/$(FEDORA_KERNEL_MODULES_RPM_aarch64)
	@ln -sf $(notdir $<) $@

clean:
	rm -rf x86_64 aarch64

# Check all download URLs are still valid (koji's unsigned paths)
check-urls:
	@echo "Checking URLs..."
	@curl -sfI "$(BUSYBOX_URL_x86_64)" > /dev/null && echo "OK: busybox x86_64" || echo "FAIL: busybox x86_64"
	@curl -sfI "$(BUSYBOX_URL_aarch64)" > /dev/null && echo "OK: busybox aarch64" || echo "FAIL: busybox aarch64"
	@curl -sfI "$(SYSTEMD_BOOT_URL_x86_64)" > /dev/null && echo "OK: systemd-boot x86_64" || echo "FAIL: systemd-boot x86_64"
	@curl -sfI "$(SYSTEMD_BOOT_URL_aarch64)" > /dev/null && echo "OK: systemd-boot aarch64" || echo "FAIL: systemd-boot aarch64"
	@curl -sfI "$(FEDORA_KERNEL_CORE_URL_x86_64)" > /dev/null && echo "OK: kernel-core x86_64" || echo "FAIL: kernel-core x86_64"
	@curl -sfI "$(FEDORA_KERNEL_CORE_URL_aarch64)" > /dev/null && echo "OK: kernel-core aarch64" || echo "FAIL: kernel-core aarch64"
	@curl -sfI "$(FEDORA_KERNEL_MODULES_URL_x86_64)" > /dev/null && echo "OK: kernel-modules-core x86_64" || echo "FAIL: kernel-modules-core x86_64"
	@curl -sfI "$(FEDORA_KERNEL_MODULES_URL_aarch64)" > /dev/null && echo "OK: kernel-modules-core aarch64" || echo "FAIL: kernel-modules-core aarch64"
