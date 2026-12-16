#!/bin/bash
# =========================================================================
# trimrouter Boot Partition & Disk Image Builder (x86_64, arm64)
# =========================================================================
set -euo pipefail
umask 022
export TZ=UTC
export LC_ALL=C

ARCH=${1:-}
if [ -z "$ARCH" ]; then
    echo "Usage: $0 <arch> [config_file] [output_name]"
    exit 1
fi
case "$ARCH" in
    x86_64|arm64) ;;
    *)
        echo "[build-image] ERROR: Unsupported architecture: $ARCH (expected x86_64 or arm64)"
        exit 1
        ;;
esac
CONFIG_FILE=${2:-config/trimrouter.toml}
OUTPUT_NAME=${3:-trimrouter.img}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export SOURCE_DATE_EPOCH

CURDIR=$(pwd)
OUTPUT="target/${ARCH}/${OUTPUT_NAME}"
mkdir -p "target/${ARCH}"

case "$OUTPUT_NAME" in
    *.tar.xz)
        IS_UPGRADE=1
        MODE="prod"
        BOOT_DIR="target/${ARCH}/boot_upgrade"
        ;;
    trimrouter-test.img)
        IS_UPGRADE=0
        MODE="test"
        BOOT_DIR="target/${ARCH}/boot_test"
        ;;
    *)
        IS_UPGRADE=0
        MODE="prod"
        BOOT_DIR="target/${ARCH}/boot_img"
        ;;
esac

if [ "$IS_UPGRADE" -eq 0 ] && [ ! -f "$CONFIG_FILE" ]; then
    echo "[build-image] ERROR: Configuration file '$CONFIG_FILE' not found."
    exit 1
fi

KERNEL="target/${ARCH}/test_boot/vmlinuz"
MODULES="target/${ARCH}/modules.erofs"
if [ "$MODE" = "test" ]; then
    INITRAMFS="target/${ARCH}/initramfs-test.cpio.gz"
else
    INITRAMFS="target/${ARCH}/initramfs.cpio.gz"
fi

if [ ! -f "$KERNEL" ]; then
    echo "[build-image] ERROR: Kernel '$KERNEL' not found. Run './scripts/extract_kernel.sh ${ARCH}' or 'make'."
    exit 1
fi
if [ ! -f "$INITRAMFS" ]; then
    echo "[build-image] ERROR: Initramfs '$INITRAMFS' not found. Run './scripts/build_initramfs.sh ${ARCH} ${MODE}' or 'make'."
    exit 1
fi
if [ ! -f "$MODULES" ]; then
    echo "[build-image] ERROR: EROFS module image '$MODULES' not found. Run 'make target/${ARCH}/modules.erofs'."
    exit 1
fi

stage_boot_payloads() {
    rm -rf "$BOOT_DIR"
    mkdir -p "$BOOT_DIR"

    case "$ARCH" in
        x86_64)
            if [ ! -f "$MODULES" ]; then
                echo "[build-image] ERROR: EROFS module image '$MODULES' not found. Run 'make target/x86_64/modules.erofs'."
                exit 1
            fi
            for tool in objcopy objdump stat; do
                if ! command -v "$tool" >/dev/null 2>&1; then
                    echo "[build-image] ERROR: Required tool '$tool' is not installed."
                    exit 1
                fi
            done

            STUB="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
            if [ ! -f "$STUB" ]; then
                echo "[build-image] ERROR: systemd-boot EFI stub not found at $STUB"
                echo "[build-image] Install it with: sudo apt-get install -y systemd-boot-efi"
                exit 1
            fi

            if [ "$MODE" = "test" ]; then
                DEFAULT_CMDLINE="console=tty0 console=ttyS0,115200 loglevel=7 panic=1 net.ifnames=0 ipv6.disable=1"
            else
                DEFAULT_CMDLINE="console=ttyS0,115200 console=tty0 loglevel=7 panic=1 net.ifnames=0 ipv6.disable=1"
            fi
            CMDLINE="${TRIMROUTER_CMDLINE:-$DEFAULT_CMDLINE}"

            mkdir -p "$BOOT_DIR/EFI/BOOT"
            CMDLINE_FILE="$BOOT_DIR/cmdline.txt"
            UKI_OUT="$BOOT_DIR/EFI/BOOT/BOOTX64.EFI"
            printf "%s" "$CMDLINE" > "$CMDLINE_FILE"

            # Build Unified Kernel Image (UKI) with dynamic page-aligned VMAs
            STUB_END_DEC=0
            while read -r _idx _name size vma _rest; do
                end=$(( 16#${vma} + 16#${size} ))
                if [ "$end" -gt "$STUB_END_DEC" ]; then
                    STUB_END_DEC=$end
                fi
            done < <(objdump -h "$STUB" | awk '/^[[:space:]]*[0-9]+[[:space:]]+\./ { print $1, $2, $3, $4 }')

            if [ "$STUB_END_DEC" -eq 0 ]; then
                echo "[build-image] ERROR: Failed to parse section VMAs from EFI stub '$STUB'."
                exit 1
            fi

            align_up() {
                echo $(( ($1 + $2 - 1) / $2 * $2 ))
            }

            PAGE_ALIGN=4096
            CMDLINE_SIZE=$(stat -c%s "$CMDLINE_FILE")
            KERNEL_SIZE=$(stat -c%s "$KERNEL")

            CMDLINE_VMA=$(align_up "$STUB_END_DEC" "$PAGE_ALIGN")
            LINUX_VMA=$(align_up $(( CMDLINE_VMA + CMDLINE_SIZE )) "$PAGE_ALIGN")
            INITRD_VMA=$(align_up $(( LINUX_VMA + KERNEL_SIZE )) "$PAGE_ALIGN")

            objcopy \
                --add-section .cmdline="$CMDLINE_FILE" --change-section-vma .cmdline="$(printf '0x%x' "$CMDLINE_VMA")" \
                --add-section .linux="$KERNEL" --change-section-vma .linux="$(printf '0x%x' "$LINUX_VMA")" \
                --add-section .initrd="$INITRAMFS" --change-section-vma .initrd="$(printf '0x%x' "$INITRD_VMA")" \
                "$STUB" "$UKI_OUT"

            cp "$MODULES" "$BOOT_DIR/modules.erofs"
            ;;

        arm64)
            FIRMWARE_DIR="/usr/lib/raspi-firmware"
            if [ ! -d "$FIRMWARE_DIR" ]; then
                echo "[build-rpi] ERROR: Debian Raspberry Pi firmware directory '$FIRMWARE_DIR' not found."
                echo "[build-rpi] Please install it using: apt-get install -y raspi-firmware"
                exit 1
            fi

            CONFIG_TXT="kernel=vmlinuz\narm_64bit=1\n\n[all]\ninitramfs initramfs.cpio.gz followkernel\nenable_uart=1\ndtparam=audio=off\nhdmi_blanking=0"

            cp "$KERNEL" "$BOOT_DIR/vmlinuz"
            cp "$INITRAMFS" "$BOOT_DIR/initramfs.cpio.gz"

            shopt -s nullglob
            FIXUP_FILES=("$FIRMWARE_DIR"/fixup*.dat)
            START_FILES=("$FIRMWARE_DIR"/start*.elf)
            DTB_FILES=("$FIRMWARE_DIR"/*.dtb)
            shopt -u nullglob

            if [ ${#FIXUP_FILES[@]} -eq 0 ] || [ ${#START_FILES[@]} -eq 0 ]; then
                echo "[build-rpi] ERROR: Required Raspberry Pi firmware files (fixup*.dat / start*.elf) missing in '$FIRMWARE_DIR'."
                exit 1
            fi
            if [ -f "$FIRMWARE_DIR/bootcode.bin" ]; then
                cp "$FIRMWARE_DIR/bootcode.bin" "$BOOT_DIR/"
            fi
            cp "${FIXUP_FILES[@]}" "$BOOT_DIR/"
            cp "${START_FILES[@]}" "$BOOT_DIR/"

            if [ ${#DTB_FILES[@]} -gt 0 ]; then
                cp "${DTB_FILES[@]}" "$BOOT_DIR/"
            fi
            if [ -d "$FIRMWARE_DIR/overlays" ]; then
                cp -r "$FIRMWARE_DIR/overlays" "$BOOT_DIR/"
            fi

            echo -e "${CONFIG_TXT}" > "$BOOT_DIR/config.txt"
            echo "console=serial0,115200 console=tty1 root=/dev/ram0 rdinit=/init quiet panic=-1 net.ifnames=0 ipv6.disable=1" > "$BOOT_DIR/cmdline.txt"

            cp "$MODULES" "$BOOT_DIR/modules.erofs"
            ;;

        *)
            echo "[build-image] ERROR: Unsupported architecture: $ARCH"
            exit 1
            ;;
    esac
}

if [ "$IS_UPGRADE" -eq 1 ]; then
    for tool in tar xz; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "[build-image] ERROR: Required tool '$tool' is not installed."
            exit 1
        fi
    done

    echo "[build-image] Building upgrade archive for ${ARCH}..."
    stage_boot_payloads

    TMP_OUT=$(mktemp "${CURDIR}/${OUTPUT}.tmp.XXXXXX")
    trap 'rm -f "$TMP_OUT"' EXIT
    (
        cd "$BOOT_DIR"
        shopt -s nullglob
        ENTRIES=(*)
        if [ ${#ENTRIES[@]} -eq 0 ]; then
            echo "[build-image] ERROR: No boot payloads staged in '$BOOT_DIR'."
            exit 1
        fi
        tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner -cf - "${ENTRIES[@]}" | xz -9 > "$TMP_OUT"
    )
    mv -f "$TMP_OUT" "${CURDIR}/${OUTPUT}"
    trap - EXIT

    echo "========================================================="
    echo "SUCCESSFULLY CREATED ${ARCH} UPGRADE ARCHIVE: ${OUTPUT}"
    echo "========================================================="
else
    for tool in dd parted mformat mcopy mmd; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "[build-image] ERROR: Required tool '$tool' is not installed."
            exit 1
        fi
    done

    echo "[build-image] Building disk image for ${ARCH}..."
    stage_boot_payloads
    find "$BOOT_DIR" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

    TMP_OUT=$(mktemp "${CURDIR}/${OUTPUT}.tmp.XXXXXX")
    TMP_CFG=$(mktemp "${CURDIR}/target/${ARCH}/trimrouter.toml.tmp.XXXXXX")
    trap 'rm -f "$TMP_OUT" "$TMP_CFG"' EXIT

    # Stage config with deterministic mtime for reproducible FAT32 image builds
    cp "$CONFIG_FILE" "$TMP_CFG"
    chmod 0644 "$TMP_CFG"
    touch -h -d "@${SOURCE_DATE_EPOCH}" "$TMP_CFG"

    # 1. Allocate blank raw disk image with bootable FAT32 partition (MBR table)
    dd if=/dev/zero of="$TMP_OUT" bs=1M count=256 2>/dev/null
    if [ "$ARCH" = "x86_64" ]; then
        parted -s "$TMP_OUT" mklabel msdos mkpart primary fat32 1MiB 240MiB set 1 boot on
    else
        parted -s "$TMP_OUT" mklabel msdos mkpart primary fat32 1MiB 240MiB
    fi

    # 2. Format partition as FAT32 with deterministic label and volume serial number
    #    (0x5452494d = ASCII "TRIM") so disk images are reproducible across builds
    mformat -v TRIMROUTER -N 0x5452494d -i "${TMP_OUT}@@1M" -F

    # 3. Copy staged boot payloads into the FAT32 partition preserving normalized timestamps
    shopt -s nullglob
    BOOT_ENTRIES=("$BOOT_DIR"/*)
    if [ ${#BOOT_ENTRIES[@]} -eq 0 ]; then
        echo "[build-image] ERROR: No boot payloads staged in '$BOOT_DIR'."
        exit 1
    fi
    mcopy -m -s -i "${TMP_OUT}@@1M" "${BOOT_ENTRIES[@]}" ::/

    # 4. Write router configuration file preserving normalized timestamp
    mmd -i "${TMP_OUT}@@1M" ::/config 2>/dev/null || true
    mcopy -m -i "${TMP_OUT}@@1M" "$TMP_CFG" ::/config/trimrouter.toml

    mv -f "$TMP_OUT" "${CURDIR}/${OUTPUT}"
    rm -f "$TMP_CFG"
    trap - EXIT

    echo "========================================================="
    echo "SUCCESSFULLY CREATED ${ARCH} IMAGE: ${OUTPUT}"
    echo "========================================================="
fi
