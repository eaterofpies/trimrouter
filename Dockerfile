# syntax=docker/dockerfile:1

# Target architecture: x86_64 or arm64
ARG ARCH="x86_64"

# =========================================================================
# Stage 0: Fast Static Checks & Unit Tests (fmt, clippy, unit tests, arm64)
# =========================================================================
FROM rust:1.100.1-slim-trixie AS checks

ENV DEBIAN_FRONTEND=noninteractive
ENV VERGEN_GIT_SHA="unknown"
ENV VERGEN_GIT_COMMIT_DATE=""
ENV VERGEN_GIT_DESCRIBE=""

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
  clang \
  libclang-dev \
  && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy \
  && rustup target add aarch64-unknown-linux-musl

WORKDIR /build

COPY Cargo.toml Cargo.lock clippy.toml build.rs Makefile ./
COPY src/ ./src/
COPY tests/ ./tests/

RUN cargo fmt --check \
  && cargo clippy --all-targets -- -D warnings \
  && cargo test --lib \
  && cargo check --target aarch64-unknown-linux-musl

# =========================================================================
# Stage 1: Build & Test Environment (pinned base image & kernel package)
# =========================================================================
FROM rust:1.100.1-slim-trixie AS builder

ARG ARCH="x86_64"

# renovate: datasource=deb depName=linux-image-amd64 versioning=deb
ARG KERNEL_PACKAGE_VERSION="6.12.117-1"

# Accept Git commit SHA and build metadata via build arguments
ARG VERGEN_GIT_SHA="unknown"
ARG VERGEN_GIT_COMMIT_DATE=""
ARG VERGEN_GIT_DESCRIBE=""

# Export build metadata environment variables for vergen (build timestamp generated automatically)
ENV VERGEN_GIT_SHA=${VERGEN_GIT_SHA}
ENV VERGEN_GIT_COMMIT_DATE=${VERGEN_GIT_COMMIT_DATE}
ENV VERGEN_GIT_DESCRIBE=${VERGEN_GIT_DESCRIBE}

ENV DEBIAN_FRONTEND=noninteractive

# Enable non-free-firmware and install kernel matching target architecture
RUN sed -i 's/Components: main/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
  && apt-get update \
  && case "${ARCH}" in \
  x86_64) KERNEL_PKG="linux-image-amd64" ;; \
  arm64)  KERNEL_PKG="linux-image-arm64" ;; \
  *) echo "Unsupported ARCH: ${ARCH}" && exit 1 ;; \
  esac \
  && if [ -n "${KERNEL_PACKAGE_VERSION}" ]; then KERNEL_PKG="${KERNEL_PKG}=${KERNEL_PACKAGE_VERSION}"; fi \
  && apt-get install -y --no-install-recommends \
  bash \
  binutils \
  ca-certificates \
  clang \
  cpio \
  curl \
  erofs-utils \
  git \
  kmod \
  less \
  libclang-dev \
  make \
  mtools \
  ovmf \
  parted \
  qemu-system-arm \
  qemu-system-x86 \
  raspi-firmware \
  ssh \
  sudo \
  systemd-boot-efi \
  vim \
  xz-utils \
  zstd \
  "${KERNEL_PKG}" \
  && rm -rf /var/lib/apt/lists/*

# Install target architecture toolchains
RUN case "${ARCH}" in \
  x86_64) rustup target add x86_64-unknown-linux-musl ;; \
  arm64)  rustup target add aarch64-unknown-linux-musl ;; \
  esac

WORKDIR /build

# Copy project sources, tests, scripts, and configuration
COPY Cargo.toml Cargo.lock clippy.toml build.rs Makefile ./
COPY scripts/ ./scripts/
COPY config/ ./config/
COPY src/ ./src/
COPY tests/ ./tests/

# 1. Run unit tests and (for x86_64) QEMU integration tests
RUN cargo test --lib \
  && if [ "${ARCH}" = "x86_64" ]; then make test-x86_64; fi

# 2. Build the production disk image and upgrade archive from scratch
RUN make target/${ARCH}/trimrouter.img target/${ARCH}/trimrouter-upgrade.tar.xz

# 3. Compress the final raw disk image with xz
RUN xz -9 -k target/${ARCH}/trimrouter.img

# =========================================================================
# Stage 2: Minimal Scratch Image Output
# =========================================================================
FROM scratch

ARG ARCH="x86_64"

COPY --from=builder /build/target/${ARCH}/trimrouter.img.xz /trimrouter-${ARCH}.img.xz
COPY --from=builder /build/target/${ARCH}/trimrouter-upgrade.tar.xz /trimrouter-${ARCH}-upgrade.tar.xz
