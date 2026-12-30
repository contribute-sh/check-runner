#!/usr/bin/env bash
# Reproducible 100% air-gapped FROM scratch OCI image builder for contribute-sh/check-runner.
# Zero external registry or network access required!
#
# Stages:
#   - Minimal /bin/sh (dash) & POSIX coreutils
#   - Python 3.12 + stdlib + pure-Python pytest
#   - Go 1.24 (CGO_ENABLED=0 static toolchain)
#   - Rust 1.100 (cargo + rustc + std rlibs + minimal gcc/GNU ld linker)
#   - All shared libraries resolved via ldd
#   - Non-root /etc/passwd & /etc/group (uid=10001 prcode, uid=10002 harness)
#   - Immutable /runner/ (0555): stage0_gate.py, go_ast_check, format_failures.py,
#     in_container_worker.py, check-all.sh
#
# Tags `contribute-sh/check-runner:simplified` and writes immutable `@sha256` digest
# metadata to `image_digest.json`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAGE="${SCRIPT_DIR}/.rootfs_stage"
IMAGE_REPO="${IMAGE_REPO:-contribute-sh/check-runner}"
IMAGE_TAG="${IMAGE_TAG:-simplified}"
IMAGE_REF="${IMAGE_REPO}:${IMAGE_TAG}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798558044}"

cleanup() {
    if [ -d "${STAGE}" ]; then
        chmod -R u+w "${STAGE}" 2>/dev/null || true
        rm -rf "${STAGE}"
    fi
}
trap cleanup EXIT

echo "[build_local] Compiling static Stage 0 Go AST checker (with G3 -ban-stub-err-not-implemented)..."
GO_BIN="${GO_BIN:-/usr/local/go/bin/go}"
if [ ! -x "${GO_BIN}" ]; then
    GO_BIN="$(command -v go)"
fi
CGO_ENABLED=0 "${GO_BIN}" build \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w" \
    -o "${SCRIPT_DIR}/runner/go_ast_check" \
    "${SCRIPT_DIR}/runner/go_ast_check.go"
chmod 0755 "${SCRIPT_DIR}/runner/go_ast_check"

echo "[build_local] Staging air-gapped rootfs into ${STAGE}..."
GCC_VER="$(gcc -dumpversion 2>/dev/null | cut -d. -f1 || true)"
GCC_VER="${GCC_VER:-13}"
rm -rf "${STAGE}"
mkdir -p \
    "${STAGE}/usr/bin" \
    "${STAGE}/usr/lib/x86_64-linux-gnu" \
    "${STAGE}/usr/lib64" \
    "${STAGE}/usr/libexec/gcc/x86_64-linux-gnu/${GCC_VER}" \
    "${STAGE}/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}" \
    "${STAGE}/usr/local/go" \
    "${STAGE}/usr/local/rust/bin" \
    "${STAGE}/usr/local/rust/lib" \
    "${STAGE}/etc" \
    "${STAGE}/runner" \
    "${STAGE}/app" \
    "${STAGE}/workspace" \
    "${STAGE}/cache" \
    "${STAGE}/build" \
    "${STAGE}/export" \
    "${STAGE}/scratch" \
    "${STAGE}/tmp" \
    "${STAGE}/dev" \
    "${STAGE}/proc"

# Usrmerge symlinks matching Ubuntu 24.04 paths (/lib/..., /lib64/..., /bin/...)
ln -s usr/bin "${STAGE}/bin"
ln -s usr/lib "${STAGE}/lib"
ln -s usr/lib64 "${STAGE}/lib64"

chmod 1777 "${STAGE}/tmp" "${STAGE}/scratch" "${STAGE}/build" "${STAGE}/export"

copy_elf_and_libs() {
    local bin_path="$1"
    local dst_path="$2"
    mkdir -p "$(dirname "${STAGE}${dst_path}")"
    cp -L "${bin_path}" "${STAGE}${dst_path}"
    chmod 0755 "${STAGE}${dst_path}"

    # Resolve all shared library dependencies recursively via ldd
    ldd "${bin_path}" 2>/dev/null | awk '
        /=> \// { print $3 }
        /^\t\// { print $1 }
    ' | while IFS= read -r lib; do
        [ -z "${lib}" ] && continue
        [ ! -e "${lib}" ] && continue
        if [ -n "${RUST_TC:-}" ]; then
            case "${lib}" in
                "${RUST_TC}"/*) continue ;;
            esac
        fi
        local target_lib="${lib}"
        # Normalize /lib -> /usr/lib and /lib64 -> /usr/lib64 so usrmerge symlinks stay intact
        case "${target_lib}" in
            /lib64/*) target_lib="/usr${target_lib}" ;;
            /lib/*)   target_lib="/usr${target_lib}" ;;
        esac
        if [ ! -e "${STAGE}${target_lib}" ]; then
            mkdir -p "$(dirname "${STAGE}${target_lib}")"
            cp -L "${lib}" "${STAGE}${target_lib}"
            chmod 0644 "${STAGE}${target_lib}"
        fi
    done
}

echo "[build_local] Staging /bin/sh (dash) & minimal POSIX coreutils..."
copy_elf_and_libs /usr/bin/dash /usr/bin/dash
ln -s dash "${STAGE}/usr/bin/sh"
for tool in env id cat ls chmod mkdir rm cp mv true false sleep head tail touch mktemp grep sed awk wc sort find xargs dirname basename tr cut diff uname test; do
    if [ -x "/usr/bin/${tool}" ]; then
        copy_elf_and_libs "/usr/bin/${tool}" "/usr/bin/${tool}"
    fi
done

echo "[build_local] Staging Python 3.12 + stdlib + pytest..."
PY_BIN="/usr/bin/python3.12"
copy_elf_and_libs "${PY_BIN}" /usr/bin/python3.12
ln -s python3.12 "${STAGE}/usr/bin/python3"
ln -s python3.12 "${STAGE}/usr/bin/python"

# Copy Python 3.12 stdlib (excluding tests/pycache/GUI to keep image lean)
mkdir -p "${STAGE}/usr/lib/python3.12"
tar -C /usr/lib/python3.12 \
    --exclude='__pycache__' \
    --exclude='test' \
    --exclude='idlelib' \
    --exclude='tkinter' \
    --exclude='turtledemo' \
    --exclude='ensurepip' \
    -cf - . | tar -C "${STAGE}/usr/lib/python3.12" -xf -

# Resolve shared libs for Python C extension modules in lib-dynload
for so in "${STAGE}"/usr/lib/python3.12/lib-dynload/*.so; do
    [ -e "${so}" ] || continue
    ldd "${so}" 2>/dev/null | awk '
        /=> \// { print $3 }
        /^\t\// { print $1 }
    ' | while IFS= read -r lib; do
        [ -z "${lib}" ] && continue
        [ ! -e "${lib}" ] && continue
        target_lib="${lib}"
        case "${target_lib}" in
            /lib64/*) target_lib="/usr${target_lib}" ;;
            /lib/*)   target_lib="/usr${target_lib}" ;;
        esac
        if [ ! -e "${STAGE}${target_lib}" ]; then
            mkdir -p "$(dirname "${STAGE}${target_lib}")"
            cp -L "${lib}" "${STAGE}${target_lib}"
            chmod 0644 "${STAGE}${target_lib}"
        fi
    done
done

# Bundle pure-Python pytest into Ubuntu dist-packages (available for check-all.sh; excluded by -I -S in Stage 3!)
mkdir -p "${STAGE}/usr/lib/python3/dist-packages"
REQUESTED_PYTEST_SITE="${PYTEST_SITE:-}"
PIPX_LOCAL_VENVS="$(pipx environment --value PIPX_LOCAL_VENVS 2>/dev/null || true)"
PIPX_PYTEST_SITE=""
if [ -n "${PIPX_LOCAL_VENVS}" ]; then
    PIPX_PYTEST_SITE="${PIPX_LOCAL_VENVS}/pytest/lib/python3.12/site-packages"
fi
PYTEST_SITE=""
for cand in \
    "${REQUESTED_PYTEST_SITE}" \
    "${PIPX_PYTEST_SITE}" \
    "${HOME}/.local/share/pipx/venvs/pytest/lib/python3.12/site-packages" \
    /opt/pipx/venvs/pytest/lib/python3.12/site-packages \
    /usr/lib/python3/dist-packages \
    /usr/local/lib/python3.12/dist-packages; do
    if [ -n "${cand}" ] && [ -d "${cand}/pytest" ]; then
        PYTEST_SITE="${cand}"
        break
    fi
done
if [ -z "${PYTEST_SITE}" ]; then
    echo "[build_local] ERROR: Could not locate pytest site-packages directory (set PYTEST_SITE)" >&2
    exit 1
fi
echo "[build_local] Staging pytest from ${PYTEST_SITE}..."
tar -C "${PYTEST_SITE}" \
    --exclude='__pycache__' \
    --exclude='*.pth' \
    -cf - . | tar -C "${STAGE}/usr/lib/python3/dist-packages" -xf -

echo "[build_local] Staging Go 1.24..."
GO_ROOT_DIR="$(dirname "$(dirname "${GO_BIN}")")"
tar -C "${GO_ROOT_DIR}" \
    --exclude='test' \
    --exclude='doc' \
    -cf - . | tar -C "${STAGE}/usr/local/go" -xf -
ln -s /usr/local/go/bin/go "${STAGE}/usr/bin/go"
ln -s /usr/local/go/bin/gofmt "${STAGE}/usr/bin/gofmt"

echo "[build_local] Staging Rust (cargo + rustc + minimal gcc/ld linker)..."
if [ -z "${RUST_TC:-}" ] || [ ! -d "${RUST_TC}" ]; then
    RUST_TC="$(rustc --print sysroot 2>/dev/null || true)"
fi
if [ -z "${RUST_TC}" ] || [ ! -d "${RUST_TC}" ]; then
    RUST_TC="/opt/rustup/toolchains/stable-x86_64-unknown-linux-gnu"
fi
if [ ! -d "${RUST_TC}" ]; then
    RUST_TC="$(dirname "$(dirname "$(readlink -f "$(command -v rustc)")")")"
fi
echo "[build_local] Staging Rust from ${RUST_TC}..."
copy_elf_and_libs "${RUST_TC}/bin/cargo" /usr/local/rust/bin/cargo
copy_elf_and_libs "${RUST_TC}/bin/rustc" /usr/local/rust/bin/rustc
if [ -x "${RUST_TC}/bin/rustdoc" ]; then
    copy_elf_and_libs "${RUST_TC}/bin/rustdoc" /usr/local/rust/bin/rustdoc
    ln -s /usr/local/rust/bin/rustdoc "${STAGE}/usr/bin/rustdoc"
fi
if [ -x "${RUST_TC}/bin/rustfmt" ]; then
    copy_elf_and_libs "${RUST_TC}/bin/rustfmt" /usr/local/rust/bin/rustfmt
    ln -s /usr/local/rust/bin/rustfmt "${STAGE}/usr/bin/rustfmt"
fi
cp -a "${RUST_TC}/lib/"*.so* "${STAGE}/usr/local/rust/lib/"
mkdir -p "${STAGE}/usr/local/rust/lib/rustlib/x86_64-unknown-linux-gnu"
cp -a "${RUST_TC}/lib/rustlib/x86_64-unknown-linux-gnu/lib" "${STAGE}/usr/local/rust/lib/rustlib/x86_64-unknown-linux-gnu/"
if [ -d "${RUST_TC}/lib/rustlib/x86_64-unknown-linux-gnu/bin" ]; then
    cp -a "${RUST_TC}/lib/rustlib/x86_64-unknown-linux-gnu/bin" "${STAGE}/usr/local/rust/lib/rustlib/x86_64-unknown-linux-gnu/"
fi
ln -s /usr/local/rust/bin/cargo "${STAGE}/usr/bin/cargo"
ln -s /usr/local/rust/bin/rustc "${STAGE}/usr/bin/rustc"

# Minimal GCC driver + GNU ld + CRT objects + libc/libm linker scripts for rustc linking
echo "[build_local] Staging GCC ${GCC_VER} driver & GNU ld linker..."
copy_elf_and_libs "/usr/bin/x86_64-linux-gnu-gcc-${GCC_VER}" "/usr/bin/x86_64-linux-gnu-gcc-${GCC_VER}"
ln -s "x86_64-linux-gnu-gcc-${GCC_VER}" "${STAGE}/usr/bin/gcc"
ln -s "x86_64-linux-gnu-gcc-${GCC_VER}" "${STAGE}/usr/bin/cc"
copy_elf_and_libs /usr/bin/x86_64-linux-gnu-ld.bfd /usr/bin/x86_64-linux-gnu-ld.bfd
ln -s x86_64-linux-gnu-ld.bfd "${STAGE}/usr/bin/ld"
ln -s x86_64-linux-gnu-ld.bfd "${STAGE}/usr/bin/x86_64-linux-gnu-ld"
copy_elf_and_libs "/usr/libexec/gcc/x86_64-linux-gnu/${GCC_VER}/collect2" "/usr/libexec/gcc/x86_64-linux-gnu/${GCC_VER}/collect2"
if [ -e "/usr/libexec/gcc/x86_64-linux-gnu/${GCC_VER}/liblto_plugin.so" ]; then
    copy_elf_and_libs "/usr/libexec/gcc/x86_64-linux-gnu/${GCC_VER}/liblto_plugin.so" "/usr/libexec/gcc/x86_64-linux-gnu/${GCC_VER}/liblto_plugin.so"
fi

cp -a "/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}/"crt*.o "${STAGE}/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}/"
cp -a "/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}/"libgcc*.a "${STAGE}/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}/"
cp -a "/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}/"libgcc_s.so* "${STAGE}/usr/lib/gcc/x86_64-linux-gnu/${GCC_VER}/" 2>/dev/null || true
cp -a /usr/lib/x86_64-linux-gnu/crt1.o \
      /usr/lib/x86_64-linux-gnu/Scrt1.o \
      /usr/lib/x86_64-linux-gnu/crti.o \
      /usr/lib/x86_64-linux-gnu/crtn.o \
      /usr/lib/x86_64-linux-gnu/libc.so \
      /usr/lib/x86_64-linux-gnu/libc_nonshared.a \
      /usr/lib/x86_64-linux-gnu/libm.so \
      /usr/lib/x86_64-linux-gnu/libmvec.so* \
      /usr/lib/x86_64-linux-gnu/libdl.so* \
      /usr/lib/x86_64-linux-gnu/libdl.a \
      /usr/lib/x86_64-linux-gnu/libpthread.so* \
      /usr/lib/x86_64-linux-gnu/libpthread.a \
      /usr/lib/x86_64-linux-gnu/librt.so* \
      /usr/lib/x86_64-linux-gnu/librt.a \
      /usr/lib/x86_64-linux-gnu/libutil.so* \
      /usr/lib/x86_64-linux-gnu/libutil.a \
      /usr/lib/x86_64-linux-gnu/libgcc_s.so* \
      "${STAGE}/usr/lib/x86_64-linux-gnu/" 2>/dev/null || true

# Ensure ld-linux loader is executable
chmod 0755 "${STAGE}"/usr/lib64/ld-linux-x86-64.so.2 2>/dev/null || true
chmod 0755 "${STAGE}"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 2>/dev/null || true

echo "[build_local] Writing /etc/passwd, /etc/group, /etc/nsswitch.conf, /etc/hosts..."
cat > "${STAGE}/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
prcode:x:10001:10001:Untrusted PR Code:/scratch:/bin/sh
harness:x:10002:10002:Trusted Harness:/scratch:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/bin/false
EOF

cat > "${STAGE}/etc/group" <<'EOF'
root:x:0:
prcode:x:10001:
harness:x:10002:
nogroup:x:65534:
EOF

cat > "${STAGE}/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files
EOF

cat > "${STAGE}/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF

echo "[build_local] Installing immutable /runner/ artifacts (0555)..."
for f in in_container_worker.py stage0_gate.py format_failures.py check-all.sh go_ast_check; do
    cp "${SCRIPT_DIR}/runner/${f}" "${STAGE}/runner/${f}"
    chmod 0555 "${STAGE}/runner/${f}"
done
chmod 0555 "${STAGE}/runner"

# Clamp mtimes for reproducible layer hashing
find "${STAGE}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} + 2>/dev/null || true

echo "[build_local] Building OCI image ${IMAGE_REF} (100% air-gapped, FROM scratch)..."
DOCKER_BUILDKIT=1 docker build \
    --no-cache \
    --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
    -t "${IMAGE_REF}" \
    -f "${SCRIPT_DIR}/Dockerfile" \
    "${SCRIPT_DIR}"

IMAGE_ID="$(docker image inspect "${IMAGE_REF}" --format '{{.Id}}')"
IMAGE_SIZE="$(docker image inspect "${IMAGE_REF}" --format '{{.Size}}')"
CREATED_AT="$(docker image inspect "${IMAGE_REF}" --format '{{.Created}}')"
REPO_DIGESTS="$(docker image inspect "${IMAGE_REF}" --format '{{json .RepoDigests}}')"
PY_VER="$(/usr/bin/python3.12 --version 2>&1)"
GO_VER="$("${GO_BIN}" version 2>&1)"
RUST_VER="$("${RUST_TC}/bin/rustc" --version 2>&1)"

python3 - <<PY
import json, pathlib
repo_digests = json.loads('${REPO_DIGESTS}')
image_id = "${IMAGE_ID}"
pinned_ref = repo_digests[0] if repo_digests else f"${IMAGE_REPO}@{image_id}"
# Ensure pinned_ref is directly inspectable locally; fall back to image_id if RepoDigests empty
meta = {
    "repository": "${IMAGE_REPO}",
    "tag": "${IMAGE_TAG}",
    "reference": "${IMAGE_REF}",
    "image_id": image_id,
    "pinned_ref": pinned_ref if repo_digests else image_id,
    "canonical_pinned_ref": f"${IMAGE_REPO}@{image_id}",
    "repo_digests": repo_digests,
    "size_bytes": int("${IMAGE_SIZE}"),
    "created_at": "${CREATED_AT}",
    "source_date_epoch": int("${SOURCE_DATE_EPOCH}"),
    "default_user": "10001:10001",
    "offline_from_scratch": True,
    "toolchains": {
        "python": "${PY_VER}",
        "go": "${GO_VER}",
        "rust": "${RUST_VER}",
        "shell": "dash (/bin/sh)",
    },
}
pathlib.Path("${SCRIPT_DIR}/image_digest.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
print(json.dumps(meta, indent=2))
PY

echo "[build_local] Done! Built ${IMAGE_REF} -> ${IMAGE_ID}"
