#!/bin/bash
# =========================================================================
# Initramfs Packager (Supports prod/test modes and all architectures)
# =========================================================================
set -euo pipefail
umask 022
export TZ=UTC
export LC_ALL=C

ARCH=${1:-}
MODE=${2:-prod} # "prod" or "test"
if [ -z "$ARCH" ]; then
    echo "Usage: $0 <arch> [prod|test]"
    exit 1
fi
case "$MODE" in
    prod|test) ;;
    *)
        echo "[build] ERROR: Unsupported initramfs mode: '$MODE' (expected 'prod' or 'test')"
        exit 1
        ;;
esac
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}

case "$ARCH" in
    x86_64)
        RUST_TARGET="x86_64-unknown-linux-musl"
        ;;
    arm64)
        RUST_TARGET="aarch64-unknown-linux-musl"
        ;;
    *)
        echo "Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

STAGING="target/${ARCH}/staging"
STAGED_MODULES="target/${ARCH}/staged_modules"

if [ "$MODE" = "test" ]; then
    BINARY="target/${RUST_TARGET}/test-fast/trimrouter"
    TEST_BINARY="target/${RUST_TARGET}/test-fast/integration_test"
else
    BINARY="target/${RUST_TARGET}/release/trimrouter"
    TEST_BINARY="target/${RUST_TARGET}/release/integration_test"
fi

# Validate required input binaries and staged modules
if [ ! -f "$BINARY" ]; then
    echo "[build] ERROR: Target binary '$BINARY' not found."
    exit 1
fi

if [ "$MODE" = "test" ] && [ ! -f "$TEST_BINARY" ]; then
    echo "[build] ERROR: Test binary '$TEST_BINARY' not found."
    exit 1
fi

if [ ! -d "$STAGED_MODULES" ]; then
    echo "[build] ERROR: Staged kernel modules directory '$STAGED_MODULES' not found. Run './scripts/stage_kernel_modules.sh $ARCH' or 'make'."
    exit 1
fi

echo "[build] Assembling initramfs staging area for ${ARCH} (mode: ${MODE})..."
rm -rf "$STAGING"
mkdir -p "$STAGING/proc" "$STAGING/sys" "$STAGING/dev" "$STAGING/run" "$STAGING/etc" "$STAGING/bin" "$STAGING/sbin"

# Copy pre-staged kernel modules (if any)
shopt -s nullglob
STAGED_ENTRIES=("$STAGED_MODULES"/*)
if [ ${#STAGED_ENTRIES[@]} -gt 0 ]; then
    cp -a "${STAGED_ENTRIES[@]}" "$STAGING/"
fi

if [ "$MODE" = "test" ]; then
    echo "[build] Copying test runner as /init..."
    cp "$TEST_BINARY" "$STAGING/init"
    cp "$BINARY" "$STAGING/bin/trimrouter"
    chmod +x "$STAGING/init" "$STAGING/bin/trimrouter"
else
    echo "[build] Copying production trimrouter as /init..."
    cp "$BINARY" "$STAGING/init"
    chmod +x "$STAGING/init"
    ln -sf ../init "$STAGING/bin/trimrouter"
fi

# Rely on devtmpfs mounted onto /dev by PID 1 at early boot (avoiding root-only
# mknod calls so root and non-root builds produce identical reproducible archives).
ln -sf ../init "${STAGING}/sbin/modprobe"

if [ "$MODE" = "test" ]; then
    INITRAMFS_NAME="initramfs-test.cpio.gz"
else
    INITRAMFS_NAME="initramfs.cpio.gz"
fi

echo "[build] Packaging initramfs into target/${ARCH}/${INITRAMFS_NAME}..."
find "$STAGING" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
TMP_OUT=$(mktemp "target/${ARCH}/${INITRAMFS_NAME}.tmp.XXXXXX")
trap 'rm -f "$TMP_OUT"' EXIT
(
    cd "$STAGING"
    LC_ALL=C find . -print0 | LC_ALL=C sort -z | cpio --null -o --reproducible --owner=0:0 --format=newc 2>/dev/null | gzip -9 -n > "${OLDPWD}/${TMP_OUT}"
)
mv -f "$TMP_OUT" "target/${ARCH}/${INITRAMFS_NAME}"
trap - EXIT
echo "[build] Initramfs archived successfully at: target/${ARCH}/${INITRAMFS_NAME}"
