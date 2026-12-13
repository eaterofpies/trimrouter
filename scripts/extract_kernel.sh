#!/bin/bash
# =========================================================================
# Generic Kernel Stager (Uses pinned local host/container kernel only)
# =========================================================================
set -euo pipefail

ARCH=${1:-}
if [ -z "$ARCH" ]; then
    echo "Usage: $0 <arch>"
    exit 1
fi

case "$ARCH" in
    x86_64)
        HOST_ARCH="x86_64"
        KERNEL_PKG="linux-image-amd64"
        ;;
    arm64)
        HOST_ARCH="aarch64"
        KERNEL_PKG="linux-image-arm64"
        ;;
    *)
        echo "[kernel-extract] ERROR: Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

CURDIR=$(pwd)
TEST_BOOT="target/${ARCH}/test_boot"
CURRENT_UNAME_M=$(uname -m)

# 1. Validate matching architecture
if [ "$CURRENT_UNAME_M" != "$HOST_ARCH" ]; then
    echo "[kernel-extract] ERROR: Architecture mismatch: Host is '$CURRENT_UNAME_M' but target is '$ARCH' (expected '$HOST_ARCH')."
    echo "[kernel-extract] Build inside a Docker container matching the target architecture."
    exit 1
fi

# 2. Locate installed kernel image (select highest version deterministically if multiple exist)
shopt -s nullglob
VMLINUZ_CANDIDATES=(/boot/vmlinuz-*)
shopt -u nullglob
if [ ${#VMLINUZ_CANDIDATES[@]} -eq 0 ]; then
    echo "[kernel-extract] ERROR: No installed kernel found in /boot/vmlinuz-*."
    echo "[kernel-extract] Please install the pinned kernel package '${KERNEL_PKG}' (e.g. via Dockerfile apt-get install)."
    exit 1
fi
if [ ${#VMLINUZ_CANDIDATES[@]} -gt 1 ]; then
    INSTALLED_VMLINUZ=$(printf '%s\n' "${VMLINUZ_CANDIDATES[@]}" | sort -V | tail -n 1)
    echo "[kernel-extract] WARNING: Multiple kernels found in /boot (${VMLINUZ_CANDIDATES[*]}); selecting newest '${INSTALLED_VMLINUZ}'."
else
    INSTALLED_VMLINUZ="${VMLINUZ_CANDIDATES[0]}"
fi

# 3. Locate installed kernel modules directory matching selected kernel version
KVER=$(basename "$INSTALLED_VMLINUZ")
KVER=${KVER#vmlinuz-}
MODULES_SRC=""
if [ -n "$KVER" ] && [ -d "/usr/lib/modules/${KVER}" ]; then
    MODULES_SRC="/usr/lib/modules"
elif [ -n "$KVER" ] && [ -d "/lib/modules/${KVER}" ]; then
    MODULES_SRC="/lib/modules"
else
    echo "[kernel-extract] ERROR: Kernel modules directory for '${KVER}' not found in /usr/lib/modules or /lib/modules."
    echo "[kernel-extract] Please install the pinned kernel package '${KERNEL_PKG}'."
    exit 1
fi

echo "[kernel-extract] Staging pinned container kernel ${KVER} for ${ARCH} from ${INSTALLED_VMLINUZ}..."
rm -rf "$TEST_BOOT"
mkdir -p "$TEST_BOOT/boot" "$TEST_BOOT/lib/modules"

# Copy kernel image and matching module hierarchy only
cp "$INSTALLED_VMLINUZ" "$TEST_BOOT/vmlinuz"
cp -a "${MODULES_SRC}/${KVER}" "$TEST_BOOT/lib/modules/"

# Support usr-merged layout symlinks
if [ ! -d "$TEST_BOOT/usr/lib" ]; then
    mkdir -p "$TEST_BOOT/usr"
    ln -sf ../lib "$TEST_BOOT/usr/lib"
fi

# Generate depmod database for guest boot
echo "[kernel-extract] Generating kernel module dependency database for $KVER..."
depmod -b "${CURDIR}/${TEST_BOOT}" "$KVER"

touch "${TEST_BOOT}/.kernel_extracted"
echo "[kernel-extract] Successfully staged pinned container kernel for ${ARCH}."
