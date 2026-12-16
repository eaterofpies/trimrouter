#!/bin/bash
# =========================================================================
# Kernel Module Pre-Stager (Caches kernel module dependency resolution)
# =========================================================================
set -euo pipefail

ARCH=${1:-}
if [ -z "$ARCH" ]; then
    echo "Usage: $0 <arch>"
    exit 1
fi
case "$ARCH" in
    x86_64|arm64) ;;
    *)
        echo "[build] ERROR: Unsupported architecture: $ARCH (expected x86_64 or arm64)"
        exit 1
        ;;
esac

CURDIR=$(pwd)
TEST_BOOT="target/${ARCH}/test_boot"
STAGED_MODULES="target/${ARCH}/staged_modules"
STAMP_FILE="target/${ARCH}/.modules_staged"
# Core routing, firewall, and storage modules required for every bootable image.
CRITICAL_DEPS=(
    erofs nft_masq nft_chain_nat nft_ct fat vfat
    nls_cp437 nls_ascii nls_utf8 nls_iso8859_1
)
# Hardware-specific drivers (optional across architectures/kernels).
OPTIONAL_DEPS=(
    virtio_net virtio_pci virtio_mmio virtio_blk virtio_scsi
    usb_storage uas xhci_pci xhci_pci_renesas xhci_hcd ehci_pci ehci_hcd uhci_hcd ohci_pci ohci_hcd
    sd_mod scsi_mod mmc_block sdhci sdhci_pci sdhci_acpi rtsx_pci_sdmmc rtsx_usb_sdmmc
    ahci libahci ata_piix ata_generic sata_nv sata_via sata_sis sata_sil sata_sil24 pata_acpi pata_amd
    nvme nvme_core
    crc32_generic crc32-pclmul crc32c_generic crc32c-intel libcrc32c
)

if [ ! -d "${TEST_BOOT}/lib/modules" ]; then
    echo "[build] ERROR: Kernel modules directory '${TEST_BOOT}/lib/modules' not found. Run './scripts/extract_kernel.sh $ARCH' or 'make'."
    exit 1
fi

shopt -s nullglob
KVER_DIRS=("${TEST_BOOT}/lib/modules"/*)
shopt -u nullglob
if [ ${#KVER_DIRS[@]} -eq 0 ] || [ ! -d "${KVER_DIRS[0]}" ]; then
    echo "[build] ERROR: No kernel version directory found inside '${TEST_BOOT}/lib/modules'."
    exit 1
fi
KVER=$(basename "${KVER_DIRS[0]}")

echo "[build] Staging kernel modules for ${ARCH} (${KVER})..."
rm -rf "$STAGED_MODULES"
mkdir -p "${STAGED_MODULES}/lib/modules/${KVER}"

if [ ! -f "${TEST_BOOT}/lib/modules/${KVER}/modules.dep" ]; then
    echo "[build] ERROR: Missing '${TEST_BOOT}/lib/modules/${KVER}/modules.dep' (extract_kernel.sh must run depmod first)."
    exit 1
fi

stage_module_with_deps() {
    local mod_name=$1
    local required=${2:-0}
    local mod_output path rel_path
    if ! mod_output=$(modprobe -d "${CURDIR}/${TEST_BOOT}" -S "$KVER" --show-depends "$mod_name" 2>&1); then
        if [ "$required" -eq 1 ]; then
            echo "[build] ERROR: Required kernel module '${mod_name}' not found for ${ARCH} (${KVER}): ${mod_output}"
            exit 1
        fi
        return 0
    fi
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        rel_path=${path#"${CURDIR}/${TEST_BOOT}/lib/modules/${KVER}/"}
        mkdir -p "${STAGED_MODULES}/lib/modules/${KVER}/$(dirname "${rel_path}")"
        cp "$path" "${STAGED_MODULES}/lib/modules/${KVER}/${rel_path}"
    done < <(printf '%s\n' "$mod_output" | awk '/^insmod/ {print $2}')
}

for dep in "${CRITICAL_DEPS[@]}"; do
    stage_module_with_deps "$dep" 1
done

for dep in "${OPTIONAL_DEPS[@]}"; do
    stage_module_with_deps "$dep" 0
done

if [ -d "${TEST_BOOT}/lib/modules/${KVER}/kernel/drivers/net/usb" ]; then
    echo "[build] Staging all USB network drivers and their dependencies..."
    while IFS= read -r ko; do
        mod_name=$(basename "$ko" | cut -d. -f1)
        stage_module_with_deps "$mod_name"
    done < <(find "${TEST_BOOT}/lib/modules/${KVER}/kernel/drivers/net/usb" \( -name "*.ko" -o -name "*.ko.*" \))
fi

echo "[build] Staging modules.dep and modules.alias for guest loading..."
cp "${TEST_BOOT}/lib/modules/${KVER}/modules.dep" "${STAGED_MODULES}/lib/modules/${KVER}/"
cp "${TEST_BOOT}/lib/modules/${KVER}/modules.alias" "${STAGED_MODULES}/lib/modules/${KVER}/"

# Decompress staged modules on host
echo "[build] Decompressing staged kernel modules on host for ${KVER}..."
while IFS= read -r comp_ko; do
    if [[ "$comp_ko" == *.xz ]]; then
        xz -d "$comp_ko"
    elif [[ "$comp_ko" == *.gz ]]; then
        gzip -d "$comp_ko"
    elif [[ "$comp_ko" == *.zst ]]; then
        zstd -d --rm "$comp_ko"
    fi
done < <(find "$STAGED_MODULES/lib/modules/${KVER}" -type f \( -name "*.ko.xz" -o -name "*.ko.gz" -o -name "*.ko.zst" \))

# Strip decompression extensions from modules.dep
if [ -f "$STAGED_MODULES/lib/modules/${KVER}/modules.dep" ]; then
    sed -i 's/\.ko\.xz/.ko/g; s/\.ko\.gz/.ko/g; s/\.ko\.zst/.ko/g' "$STAGED_MODULES/lib/modules/${KVER}/modules.dep"
fi

touch "$STAMP_FILE"
echo "[build] Staged kernel modules cached at: ${STAGED_MODULES}"
