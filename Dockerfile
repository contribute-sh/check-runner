# 100% Air-Gapped, Reproducible Distroless OCI Check-Runner Image (contribute-sh/check-runner)
# Intentionally omits any external BuildKit parser directive so builds never contact external registries.
# Stages host Python 3.12 + pytest, Go 1.24, Rust 1.100 (cargo/rustc/minimal gcc+ld), dash,
# immutable /runner/ tools (0555), and non-root UIDs (prcode=10001, harness=10002).
FROM scratch

LABEL org.opencontainers.image.title="contribute-sh/check-runner" \
      org.opencontainers.image.description="Hardened rootless --network=none OCI check-runner for contribute.sh (Python 3.12, Go 1.24, Rust 1.100, Stage 0 AST/sanitizer gates, Stage-1/3 black-box workers, G8 failure-first formatter)" \
      org.opencontainers.image.source="https://github.com/contribute-sh/check-runner" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="simplified"

COPY .rootfs_stage/ /

ENV PATH="/usr/local/rust/bin:/usr/local/go/bin:/usr/bin:/bin" \
    GOROOT="/usr/local/go" \
    CGO_ENABLED="0" \
    GOPROXY="off" \
    GOSUMDB="off" \
    GOCACHE="/scratch/gocache" \
    GOPATH="/scratch/gopath" \
    CARGO_HOME="/scratch/cargo" \
    RUSTUP_HOME="/usr/local/rust" \
    RUSTFLAGS="-C linker-features=-lld" \
    HOME="/scratch" \
    TMPDIR="/tmp" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONSAFEPATH="1"

WORKDIR /workspace
USER 10001:10001
ENTRYPOINT ["/bin/sh"]
