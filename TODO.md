# TODO List

- Investigate adding 32-bit `armhf` (`arm-unknown-linux-musleabihf`) support again in the future (e.g., emitting a direct `libc::sock_filter` / `prctl(PR_SET_SECCOMP)` cBPF filter with 32-bit musl time64 syscalls instead of relying on `seccompiler`, which only supports 64-bit targets).
