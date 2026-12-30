#!/bin/sh
# Immutable in-container preflight entrypoint for contribute-sh/check-runner.
# Runs inside the hardened rootless --network=none --read-only container (uid=10001).
#
# Guarantees:
#   - 100% POSIX sh (dash) compatible (no bashisms, zero external network access)
#   - Works with `/workspace:ro`, `/cache:ro`, and `/tmp:rw,noexec,nosuid`
#   - Uses dedicated ephemeral `/build:rw,exec,nosuid,nodev` for Go/Rust build+test artifacts
#   - Enforces Stage 0 static gate (unless --skip-stage0 is passed by host runner)
#   - Formats ALL Go / pytest / Rust test output through G8 `/runner/format_failures.py`
#     so failing test names and `got != want` diffs ALWAYS surface FIRST!
set -eu

WORKSPACE="/workspace"
LANG_MODE="auto"
RUN_MODE="all"
PR_KIND="build"
SKIP_STAGE0="0"
BAN_STUB_ERR="0"
CHANGED_FILES=""
ALLOWED_PATHS=""
FAIL_ON_SKIP="1"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --workspace)
            WORKSPACE="$2"
            shift 2
            ;;
        --lang)
            LANG_MODE="$2"
            shift 2
            ;;
        --mode)
            RUN_MODE="$2"
            shift 2
            ;;
        --pr-kind)
            PR_KIND="$2"
            shift 2
            ;;
        --skip-stage0)
            SKIP_STAGE0="1"
            shift 1
            ;;
        --ban-stub-err-not-implemented)
            BAN_STUB_ERR="1"
            shift 1
            ;;
        --changed-files)
            CHANGED_FILES="$2"
            shift 2
            ;;
        --allowed-paths)
            ALLOWED_PATHS="$2"
            shift 2
            ;;
        --allow-skips)
            FAIL_ON_SKIP="0"
            shift 1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: /runner/check-all.sh [options]
  --workspace <dir>                 Target workspace path (default: /workspace)
  --lang <auto|go|rust|python|all>  Language suite to execute (default: auto)
  --mode <all|stage0|build|test>    Execution phase (default: all)
  --pr-kind <build|design|shape|upkeep|reverts|amendment|test_defect_amendment>
  --ban-stub-err-not-implemented    Enable G3 design smoke-test ban in Stage 0
  --changed-files <csv>             Optional changed file list for Stage 0 scope check
  --allowed-paths <csv>             Optional allowed path prefix list for Stage 0
  --skip-stage0                     Skip in-container Stage 0 (when already run on host)
  --allow-skips                     Do not fail on skipped tests (default: skips fail)
EOF
            exit 0
            ;;
        *)
            echo "[check-all] ERROR: Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

# Select writable ephemeral build root: prefer `/build` (mounted rw,exec,nosuid,nodev),
# falling back cleanly to `/scratch` or `/tmp` if a bare docker invocation omitted `/build`.
if [ -d /build ] && [ -w /build ]; then
    BUILD_ROOT="/build"
    BUILD_IS_EXEC="1"
elif [ -d /scratch ] && [ -w /scratch ]; then
    BUILD_ROOT="/scratch"
    BUILD_IS_EXEC="0"
else
    BUILD_ROOT="/tmp"
    BUILD_IS_EXEC="0"
fi

mkdir -p "${BUILD_ROOT}/logs" "${BUILD_ROOT}/gocache" "${BUILD_ROOT}/gotmp" "${BUILD_ROOT}/gopath" "${BUILD_ROOT}/cargo" "${BUILD_ROOT}/cargo-target" "${BUILD_ROOT}/pytest_cache"

export HOME="${BUILD_ROOT}"
export TMPDIR="/tmp"
export GOCACHE="${BUILD_ROOT}/gocache"
export GOTMPDIR="${BUILD_ROOT}/gotmp"
export GOPATH="${BUILD_ROOT}/gopath"
export GOPROXY="off"
export GOSUMDB="off"
export CGO_ENABLED="0"
export CARGO_HOME="${BUILD_ROOT}/cargo"
export CARGO_TARGET_DIR="${BUILD_ROOT}/cargo-target"
export RUSTFLAGS="-C linker-features=-lld"
export PYTHONDONTWRITEBYTECODE="1"
export PYTHONSAFEPATH="1"

if [ -d /cache/gomodcache ]; then
    export GOMODCACHE="/cache/gomodcache"
fi

OVERALL_RC=0
SKIP_FLAG=""
if [ "${FAIL_ON_SKIP}" = "1" ]; then
    SKIP_FLAG="--fail-on-skip"
fi

# 1. Stage 0 static gate (AST / hook / dotfile-safe path / BiDi / prompt-injection / G3)
if [ "${SKIP_STAGE0}" = "0" ]; then
    set -- /usr/bin/python3.12 -I /runner/stage0_gate.py \
        --workspace "${WORKSPACE}" \
        --pr-kind "${PR_KIND}" \
        --go-ast-bin /runner/go_ast_check
    if [ "${BAN_STUB_ERR}" = "1" ]; then
        set -- "$@" --ban-stub-err-not-implemented
    fi
    if [ -n "${CHANGED_FILES}" ]; then
        set -- "$@" --changed-files "${CHANGED_FILES}"
    fi
    if [ -n "${ALLOWED_PATHS}" ]; then
        set -- "$@" --allowed-paths "${ALLOWED_PATHS}"
    fi
    if ! "$@"; then
        echo "[check-all] Stage 0 static gate FAILED." >&2
        exit 1
    fi
fi

if [ "${RUN_MODE}" = "stage0" ]; then
    echo "[check-all] Stage 0 completed cleanly."
    exit 0
fi

# Detect languages present in workspace
RUN_GO="0"
RUN_RUST="0"
RUN_PY="0"

case "${LANG_MODE}" in
    go) RUN_GO="1" ;;
    rust) RUN_RUST="1" ;;
    python) RUN_PY="1" ;;
    all|auto)
        if [ -f "${WORKSPACE}/go.mod" ]; then
            RUN_GO="1"
        fi
        if [ -f "${WORKSPACE}/Cargo.toml" ]; then
            RUN_RUST="1"
        fi
        if [ -f "${WORKSPACE}/pyproject.toml" ] || [ -f "${WORKSPACE}/pytest.ini" ] || [ -f "${WORKSPACE}/setup.py" ] || find "${WORKSPACE}" -maxdepth 3 -name 'test_*.py' 2>/dev/null | grep -q .; then
            RUN_PY="1"
        fi
        ;;
    *)
        echo "[check-all] ERROR: Unsupported --lang '${LANG_MODE}'" >&2
        exit 2
        ;;
esac

if [ "${RUN_GO}" = "0" ] && [ "${RUN_RUST}" = "0" ] && [ "${RUN_PY}" = "0" ]; then
    echo "[check-all] No Go, Rust, or Python project detected in ${WORKSPACE}."
    exit 0
fi

# 2. Go offline build, vet & G8 failure-first test execution
if [ "${RUN_GO}" = "1" ]; then
    echo "[check-all] === Go offline checks ==="
    cd "${WORKSPACE}"
    if [ "${RUN_MODE}" = "all" ] || [ "${RUN_MODE}" = "build" ]; then
        if ! /usr/local/go/bin/go build ./...; then
            echo "[check-all] Go offline build FAILED." >&2
            OVERALL_RC=1
        elif ! /usr/local/go/bin/go vet ./...; then
            echo "[check-all] Go vet FAILED." >&2
            OVERALL_RC=1
        fi
    fi

    if [ "${OVERALL_RC}" = "0" ] && { [ "${RUN_MODE}" = "all" ] || [ "${RUN_MODE}" = "test" ]; }; then
        if [ "${BUILD_IS_EXEC}" != "1" ]; then
            echo "[check-all] WARNING: /build is not mounted exec; mount --tmpfs /build:rw,exec,nosuid,nodev,size=256m or use scripts/run_check_runner.sh" >&2
        fi
        GO_LOG="${BUILD_ROOT}/logs/go_test.jsonl"
        GO_TEST_RC=0
        /usr/local/go/bin/go test -p 1 -json -count=1 ./... > "${GO_LOG}" 2>&1 || GO_TEST_RC=$?
        FMT_RC=0
        # shellcheck disable=SC2086
        /usr/bin/python3.12 -I /runner/format_failures.py --format go-json ${SKIP_FLAG} --input "${GO_LOG}" || FMT_RC=$?
        if [ "${GO_TEST_RC}" -ne 0 ] || [ "${FMT_RC}" -ne 0 ]; then
            OVERALL_RC=1
        fi
    fi
fi

# 3. Rust offline build & G8 failure-first test execution
if [ "${RUN_RUST}" = "1" ]; then
    echo "[check-all] === Rust offline checks ==="
    cd "${WORKSPACE}"
    LOCK_FLAG=""
    if [ -f "${WORKSPACE}/Cargo.lock" ]; then
        LOCK_FLAG="--locked"
    fi
    if [ "${RUN_MODE}" = "all" ] || [ "${RUN_MODE}" = "build" ]; then
        # shellcheck disable=SC2086
        if ! /usr/local/rust/bin/cargo build --offline ${LOCK_FLAG}; then
            echo "[check-all] Rust offline cargo build FAILED." >&2
            OVERALL_RC=1
        fi
    fi

    if [ "${OVERALL_RC}" = "0" ] && { [ "${RUN_MODE}" = "all" ] || [ "${RUN_MODE}" = "test" ]; }; then
        if [ "${BUILD_IS_EXEC}" != "1" ]; then
            echo "[check-all] WARNING: /build is not mounted exec; mount --tmpfs /build:rw,exec,nosuid,nodev,size=256m or use scripts/run_check_runner.sh" >&2
        fi
        RS_LOG="${BUILD_ROOT}/logs/cargo_test.log"
        RS_TEST_RC=0
        # shellcheck disable=SC2086
        /usr/local/rust/bin/cargo test --offline ${LOCK_FLAG} --all-targets -- --test-threads=1 > "${RS_LOG}" 2>&1 || RS_TEST_RC=$?
        FMT_RC=0
        # shellcheck disable=SC2086
        /usr/bin/python3.12 -I /runner/format_failures.py --format rust ${SKIP_FLAG} --input "${RS_LOG}" || FMT_RC=$?
        if [ "${RS_TEST_RC}" -ne 0 ] || [ "${FMT_RC}" -ne 0 ]; then
            OVERALL_RC=1
        fi
    fi
fi

# 4. Python offline syntax check & G8 failure-first pytest execution
if [ "${RUN_PY}" = "1" ]; then
    echo "[check-all] === Python offline checks ==="
    cd "${WORKSPACE}"
    if [ "${RUN_MODE}" = "all" ] || [ "${RUN_MODE}" = "build" ]; then
        if ! /usr/bin/python3.12 -I -c '
import ast, pathlib, sys
root = pathlib.Path(sys.argv[1])
errors = []
for p in sorted(root.rglob("*.py")):
    rel = p.relative_to(root).as_posix()
    if any(part in {".git", "__pycache__", ".venv", "target", "node_modules"} for part in rel.split("/")):
        continue
    try:
        ast.parse(p.read_text(encoding="utf-8"), filename=rel)
    except SyntaxError as exc:
        errors.append(f"{rel}:{exc.lineno}: {exc.msg}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    raise SystemExit(1)
' "${WORKSPACE}"; then
            echo "[check-all] Python syntax check FAILED." >&2
            OVERALL_RC=1
        fi
    fi

    if [ "${OVERALL_RC}" = "0" ] && { [ "${RUN_MODE}" = "all" ] || [ "${RUN_MODE}" = "test" ]; }; then
        PY_LOG="${BUILD_ROOT}/logs/pytest.log"
        PY_JUNIT="${BUILD_ROOT}/logs/pytest_junit.xml"
        PY_TEST_RC=0
        /usr/bin/python3.12 -I -c '
import sys, pytest
ws, junit = sys.argv[1], sys.argv[2]
sys.path.insert(0, ws)
raise SystemExit(pytest.main([
    ws,
    "-v",
    "--tb=short",
    "-p", "no:cacheprovider",
    "--junitxml=" + junit,
]))
' "${WORKSPACE}" "${PY_JUNIT}" > "${PY_LOG}" 2>&1 || PY_TEST_RC=$?
        FMT_RC=0
        if [ -s "${PY_LOG}" ]; then
            # Parse full pytest text (rich `E assert` lines) with G8 failure-first formatter
            # shellcheck disable=SC2086
            /usr/bin/python3.12 -I /runner/format_failures.py --format pytest ${SKIP_FLAG} --input "${PY_LOG}" || FMT_RC=$?
        elif [ -s "${PY_JUNIT}" ]; then
            # Fallback to JUnit XML if stdout log was empty
            # shellcheck disable=SC2086
            /usr/bin/python3.12 -I /runner/format_failures.py --format junit-xml ${SKIP_FLAG} --input "${PY_JUNIT}" || FMT_RC=$?
        fi
        if [ "${PY_TEST_RC}" -ne 0 ] || [ "${FMT_RC}" -ne 0 ]; then
            OVERALL_RC=1
        fi
    fi
fi

exit "${OVERALL_RC}"
