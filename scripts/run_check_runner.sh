#!/usr/bin/env bash
# One-command hardened local & CI preflight wrapper for contribute.sh check-runner.
# Referenced by contribute-sh/ideas/join.txt and contribute-sh/system-template CI workflows.
#
# Security guarantees:
#   - STRICTLY enforces immutable `@sha256:<64-hex>` (or bare `sha256:<64-hex>`) digest pinning.
#   - REJECTS floating tags (`:latest`, `:v1`, `:simplified`) before touching Docker!
#   - ALWAYS enforces mandatory container isolation flags:
#       --rm --init --network=none --read-only --cap-drop=ALL
#       --security-opt=no-new-privileges --pids-limit=256
#       --memory=<mem> --memory-swap=<mem> --cpus=<cpus>
#       --tmpfs /tmp:rw,noexec,nosuid,size=128m
#       --tmpfs /scratch:rw,noexec,nosuid,size=64m
#       --tmpfs /build:rw,exec,nosuid,nodev,size=256m
#       --user 10001:10001
#   - Mounts workspace strictly `:ro` and optional cache strictly `:ro`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

IMAGE_REF="${CHECK_RUNNER_IMAGE:-}"
LOCKFILE=""
WORKSPACE="${PWD}"
CACHE_DIR=""
MEMORY_LIMIT="512m"
PIDS_LIMIT="256"
CPUS="1"
TMP_SIZE="128m"
BUILD_SIZE="256m"
DRY_RUN="0"
PULL_IF_MISSING="0"
CUSTOM_CMD=()
CHECK_ALL_ARGS=()

usage() {
    cat <<'EOF'
Usage: run_check_runner.sh [options] [-- <custom container command...>]

Options:
  --image <ref@sha256:...>          Pinned OCI image reference (or env CHECK_RUNNER_IMAGE)
  --lockfile <path>                 Read pinned image reference from check-runner.lock or image_digest.json
  --workspace <dir>                 Host workspace mounted read-only at /workspace:ro (default: $PWD)
  --cache <dir>                     Optional host cache mounted read-only at /cache:ro
  --lang <auto|go|rust|python|all>  Language passed to /runner/check-all.sh (default: auto)
  --mode <all|stage0|build|test>    Mode passed to /runner/check-all.sh (default: all)
  --pr-kind <kind>                  PR kind passed to /runner/check-all.sh (default: build)
  --ban-stub-err-not-implemented    Enable G3 design smoke-test ban on runtime ErrNotImplemented
  --changed-files <csv>             Changed files list for Stage 0 gate
  --allowed-paths <csv>             Allowed path prefixes for Stage 0 gate
  --skip-stage0                     Skip in-container Stage 0 gate
  --allow-skips                     Allow skipped tests without failing
  --memory <limit>                  Memory AND memory-swap ceiling (default: 512m)
  --pids-limit <n>                  Container PID ceiling (default: 256)
  --cpus <n>                        CPU quota (default: 1)
  --pull                            Allow `docker pull` if pinned digest is absent locally
  --dry-run                         Validate digest & print exact docker run command without executing
  -- <cmd...>                       Run a custom command inside the hardened container
                                    (passes --entrypoint "" unless first arg is -c for /bin/sh)
  -h, --help                        Show this help
EOF
}

extract_ref_from_file() {
    local f="$1"
    if [ ! -f "${f}" ]; then
        return 1
    fi
    case "${f}" in
        *.json)
            python3 - "${f}" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
ref = data.get("pinned_ref") or data.get("image_id") or ""
print(ref.strip())
PY
            ;;
        *)
            # Parse first non-comment, non-empty line (supports `IMAGE_REF=...`, `CHECK_RUNNER_IMAGE=...`,
            # `IMAGE=...`, or bare `ghcr.io/...` @sha256 digest lines)
            awk '
                /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
                {
                    sub(/^[[:space:]]*(CHECK_RUNNER_IMAGE|IMAGE_REF|IMAGE|image)[[:space:]]*=[[:space:]]*/, "", $0)
                    gsub(/^["'\'']|["'\'']$/, "", $0)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
                    print $0
                    exit
                }
            ' "${f}"
            ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --image)
            IMAGE_REF="$2"
            shift 2
            ;;
        --lockfile)
            LOCKFILE="$2"
            shift 2
            ;;
        --workspace)
            WORKSPACE="$2"
            shift 2
            ;;
        --cache)
            CACHE_DIR="$2"
            shift 2
            ;;
        --lang|--mode|--pr-kind|--changed-files|--allowed-paths)
            CHECK_ALL_ARGS+=("$1" "$2")
            shift 2
            ;;
        --ban-stub-err-not-implemented|--skip-stage0|--allow-skips)
            CHECK_ALL_ARGS+=("$1")
            shift 1
            ;;
        --memory)
            MEMORY_LIMIT="$2"
            shift 2
            ;;
        --pids-limit)
            PIDS_LIMIT="$2"
            shift 2
            ;;
        --cpus)
            CPUS="$2"
            shift 2
            ;;
        --pull)
            PULL_IF_MISSING="1"
            shift 1
            ;;
        --dry-run)
            DRY_RUN="1"
            shift 1
            ;;
        --)
            shift 1
            CUSTOM_CMD=("$@")
            break
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Auto-discover pinned digest if --image / CHECK_RUNNER_IMAGE not explicitly supplied
if [ -z "${IMAGE_REF}" ]; then
    if [ -n "${LOCKFILE}" ]; then
        IMAGE_REF="$(extract_ref_from_file "${LOCKFILE}")"
    elif [ -f "${WORKSPACE}/check-runner.lock" ]; then
        IMAGE_REF="$(extract_ref_from_file "${WORKSPACE}/check-runner.lock")"
    elif [ -f "${REPO_ROOT}/image_digest.json" ]; then
        IMAGE_REF="$(extract_ref_from_file "${REPO_ROOT}/image_digest.json")"
    fi
fi

if [ -z "${IMAGE_REF}" ]; then
    echo "ERROR: No check-runner image reference provided." >&2
    echo "       Pass --image <repo>@sha256:<64-hex>, set CHECK_RUNNER_IMAGE, or provide check-runner.lock / image_digest.json." >&2
    exit 2
fi

# STRICT IMMUTABLE DIGEST ENFORCEMENT (rejects all floating tags!)
if ! printf '%s' "${IMAGE_REF}" | grep -Eq '^([a-zA-Z0-9._/-]+(:[a-zA-Z0-9._-]+)?@)?sha256:[0-9a-f]{64}$'; then
    echo "ERROR: Floating or unpinned check-runner image reference REJECTED: '${IMAGE_REF}'" >&2
    echo "       Only immutable @sha256:<64-lowercase-hex> (or sha256:<64-hex>) references are permitted." >&2
    exit 2
fi

if [ ! -d "${WORKSPACE}" ]; then
    echo "ERROR: Workspace directory does not exist: ${WORKSPACE}" >&2
    exit 2
fi
WORKSPACE_ABS="$(cd "${WORKSPACE}" && pwd)"

CACHE_ARGS=()
if [ -n "${CACHE_DIR}" ]; then
    if [ ! -d "${CACHE_DIR}" ]; then
        echo "ERROR: Cache directory does not exist: ${CACHE_DIR}" >&2
        exit 2
    fi
    CACHE_ABS="$(cd "${CACHE_DIR}" && pwd)"
    CACHE_ARGS=(-v "${CACHE_ABS}:/cache:ro")
fi

# Verify digest exists locally (or pull only when explicitly authorized)
if [ "${DRY_RUN}" = "0" ]; then
    if ! docker image inspect "${IMAGE_REF}" >/dev/null 2>&1; then
        if [ "${PULL_IF_MISSING}" = "1" ]; then
            docker pull "${IMAGE_REF}"
        else
            echo "ERROR: Pinned image digest not present in local Docker store: ${IMAGE_REF}" >&2
            echo "       Build locally via ./build_local.sh or pass --pull to fetch from registry." >&2
            exit 3
        fi
    fi

    # Cross-verify local image ID / RepoDigests matches requested digest exactly
    EXPECTED_DIGEST="${IMAGE_REF##*@}"
    INSPECTED_ID="$(docker image inspect "${IMAGE_REF}" --format '{{.Id}}')"
    INSPECTED_REPO_DIGESTS="$(docker image inspect "${IMAGE_REF}" --format '{{json .RepoDigests}}')"
    if [ "${INSPECTED_ID}" != "${EXPECTED_DIGEST}" ] && ! printf '%s' "${INSPECTED_REPO_DIGESTS}" | grep -Fq "@${EXPECTED_DIGEST}"; then
        echo "ERROR: Image digest verification mismatch! Expected ${EXPECTED_DIGEST}, got Id=${INSPECTED_ID} RepoDigests=${INSPECTED_REPO_DIGESTS}" >&2
        exit 3
    fi
fi

ENTRYPOINT_ARGS=()
if [ "${#CUSTOM_CMD[@]}" -gt 0 ] && [ "${CUSTOM_CMD[0]}" != "-c" ]; then
    ENTRYPOINT_ARGS=(--entrypoint "")
fi

DOCKER_CMD=(
    docker run
    --rm
    --init
    --network=none
    --read-only
    --cap-drop=ALL
    --security-opt=no-new-privileges
    "--pids-limit=${PIDS_LIMIT}"
    "--memory=${MEMORY_LIMIT}"
    "--memory-swap=${MEMORY_LIMIT}"
    "--cpus=${CPUS}"
    --tmpfs "/tmp:rw,noexec,nosuid,size=${TMP_SIZE}"
    --tmpfs "/scratch:rw,noexec,nosuid,size=64m"
    --tmpfs "/build:rw,exec,nosuid,nodev,size=${BUILD_SIZE}"
    --user 10001:10001
    -e "PYTHONSAFEPATH=1"
    -e "PYTHONDONTWRITEBYTECODE=1"
    -e "GOPROXY=off"
    -e "GOSUMDB=off"
    -e "CGO_ENABLED=0"
    -e "RUSTFLAGS=-C linker-features=-lld"
    -v "${WORKSPACE_ABS}:/workspace:ro"
    "${CACHE_ARGS[@]}"
    "${ENTRYPOINT_ARGS[@]}"
    "${IMAGE_REF}"
)

if [ "${#CUSTOM_CMD[@]}" -gt 0 ]; then
    DOCKER_CMD+=("${CUSTOM_CMD[@]}")
else
    DOCKER_CMD+=(/runner/check-all.sh "${CHECK_ALL_ARGS[@]}")
fi

if [ "${DRY_RUN}" = "1" ]; then
    printf '%q ' "${DOCKER_CMD[@]}"
    printf '\n'
    exit 0
fi

exec "${DOCKER_CMD[@]}"
