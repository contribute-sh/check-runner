# contribute-sh/check-runner

Hardened, air-gapped, rootless `--network=none` OCI check-runner, sealed black-box case runner, and host wrapper for [`contribute.sh`](https://github.com/contribute-sh).

Packages all 10 live Docker/kernel/Python/Go/Rust sandbox hardening lessons, the **G3 `ErrNotImplemented` design smoke-test ban**, **G8 failure-first structured log extraction**, and **answer-exfiltration-sealed Stage-1 → Stage-3 execution** into a reproducible `FROM scratch` OCI image (`uid=10001 prcode`) and reusable host/CI wrappers.

---

## Security & Hardening Architecture

1. **Immutable `@sha256` Digest Pinning:** `runner/check_runner.py` (`verify_pinned_image`), `scripts/run_check_runner.sh`, and `scripts/run_sealed_cases.py` strictly require `@sha256:<64-hex>` (or bare `sha256:<64-hex>`) and reject all floating tags (`:latest`, `:v1`, `:simplified`) with exit code `2`.
2. **100% Air-Gapped `FROM scratch` OCI Image:** `Dockerfile` intentionally omits `# syntax=` so BuildKit never contacts external registries. `build_local.sh` stages Python 3.12 (+ `pytest`), Go 1.24 (`CGO_ENABLED=0`), Rust 1.100 (`cargo`/`rustc`/minimal `gcc`+GNU `ld`), `/bin/sh` (`dash`), immutable `/runner/` (`0555`), `/app` mountpoint, and non-root `/etc/passwd` (`uid=10001 prcode`, `uid=10002 harness`).
3. **Mandatory Container Isolation Flags:**
   ```text
   --init --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
   --pids-limit=256 --memory=512m --memory-swap=512m --cpus=1
   --tmpfs /tmp:rw,noexec,nosuid,size=128m --tmpfs /scratch:rw,noexec,nosuid,size=64m
   --user 10001:10001
   ```
   - `--memory-swap` is **always** paired equal to `--memory` so swap-enabled hosts cannot bypass cgroup OOM limits.
   - Workspace (`/workspace` or sealed `/app`) and `main`-warmed caches (`/cache`) are mounted strictly `:ro` with before/after SHA-256 tree integrity checks.
4. **Stage 0 Static Gate (`runner/stage0_gate.py` + static `runner/go_ast_check`):**
   - **Dotfile-preserving POSIX path normalization** (never `.lstrip("./")`), strictly protecting `.github/`, `.cargo/`, `spec/`, `tests/`, `harness/`, and `cmd/worker/`.
   - Rejects `..` traversal, absolute paths, and NUL bytes.
   - Blocks Python hook/bootstrap files (`conftest.py`, `sitecustomize.py`, `usercustomize.py`, `*.pth`) and `sys.meta_path`/`sys.path_hooks` AST access.
   - Blocks Rust compile-time/runner hijacks (`build.rs`, `.cargo/config(.toml)`, `[package].build`, `[build-dependencies]`, `[lib] proc-macro = true`, `crate-type = ["proc-macro"]`, and `#[proc_macro*]` attributes anywhere on a line).
   - Blocks Go unsafe/lifecycle/native hooks via Go's own `go/parser` AST analyzer (`func init()`, `//go:linkname`, `//go:cgo_*`, `import "C"`, package-level `var _ = func()...()` IIFEs, and native `.s`/`.S`/`.c`/`.h`/`.syso` files).
   - **G3 Design Smoke-Test Ban (`-ban-stub-err-not-implemented`):** Rejects runtime `ErrNotImplemented` assertions inside `*_test.go` on `design` PRs while allowing compile-time-only signature assertions (`var _ func(...) = pkg.Impl`).
   - **BiDi / Zero-Width Unicode & Prompt-Injection Scanner:** Flags Trojan Source BiDi controls (`U+202A–U+202E`, `U+2066–U+2069`, `U+061C`, `U+200E`, `U+200F`), invisible/zero-width runes, Unicode tag characters, suspicious control characters, and prompt-injection markers.
5. **Stage-1 Offline Build → Stage-3 Per-Case `:ro` Sealed Black-Box Execution (`scripts/run_sealed_cases.py` & `runner/check_runner.py`):**
   - Never trusts in-process `pytest`, `go test`, or `cargo test` for untrusted PR verdicts.
   - **Answer-Exfiltration Sealing:** `scripts/run_sealed_cases.py` NEVER mounts `tests/`, `tests/cases/`, `tests/fresh/`, `tests/manifest.d/`, `cases/`, `spec/`, `.git/`, `harness/`, `manifest.json`, or any `--fresh-dir`/`--fresh-file` inside EITHER Stage 1 or Stage 3.
   - Stage 1 stages a symlink-free sanitized copy and, for Go/Rust targets, compiles offline using `--tmpfs /build:rw,exec,nosuid,nodev,size=256m` (keeping `/tmp` strictly `noexec`) and exports ONLY the flat `0555` binary (plus `VERSION` if present).
   - Stage 3 mounts ONLY the `:ro` binary (or sanitized `/app:ro` copy for scripts) per case with `--init --entrypoint ""` (`ppid == 1`, direct argv, no shell), passes ONLY `args` and `stdin`, compares `stdout`/`stderr`/`exit` strictly on the host, and unconditionally removes containers in `finally:`.
   - Emits G8 Failure-First JSON with `"failing_cases"` strictly FIRST before `"passed"`, `"stage"`, `"image_digest"`, `"summary"`, `"cases"`, `"clauses"`, `"stage0"`, and `"formatted_summary"`.
6. **G8 Failure-First Structured Log Formatter (`runner/format_failures.py`):**
   - Parses `go test -json`, `pytest` (JSON, JUnit XML, and text), and Rust `cargo test` (text & libtest JSON).
   - **Always** emits failing test names and exact `got != want` / `left != right` / `AssertionError` diffs **FIRST** before any passing-test summary — eliminating silent `tail -40` truncation when 100+ passing tests print later.

---

## Repository Layout

```text
check-runner/
├── Dockerfile                          # Air-gapped FROM scratch image (no # syntax=)
├── .dockerignore
├── build_local.sh                      # Builds contribute-sh/check-runner:simplified + image_digest.json
├── .github/workflows/publish-image.yml # GHCR @sha256 release + SPDX SBOM + OIDC attestations
├── LICENSE                             # Apache-2.0
├── runner/
│   ├── __init__.py
│   ├── stage0_gate.py                  # Stage 0 static path, hook, AST, G3, BiDi & injection gate
│   ├── go_ast_check.go                 # Go go/parser AST analyzer (+ -ban-stub-err-not-implemented)
│   ├── go_ast_check                    # Compiled static binary (built by build_local.sh)
│   ├── format_failures.py              # G8 failure-first structured log formatter
│   ├── in_container_worker.py          # Single-case isolated Python worker (ppid=1, high FD)
│   ├── check_runner.py                 # HardenedCheckRunner (Stage 0 + Stage 1 -> Stage 3)
│   └── check-all.sh                    # Immutable POSIX sh in-container preflight entrypoint
├── scripts/
│   ├── run_check_runner.sh             # One-command digest-pinned local & CI preflight wrapper
│   └── run_sealed_cases.py             # Stage-1 -> Stage-3 sealed black-box case runner (G8 JSON)
├── verify_runner.py                    # Live Docker self-verification suite (28 checks)
└── verification_results.json           # Generated live verification proof report
```

---

## Quick Start

### 1. Build the Air-Gapped OCI Image Locally

```bash
./build_local.sh
```

This compiles `runner/go_ast_check`, builds `contribute-sh/check-runner:simplified` completely offline (`FROM scratch`), and writes the immutable `@sha256` digest to `image_digest.json`.

### 2. Run Sealed Black-Box Cases (Standard + Reviewer Fresh Cases)

```bash
./scripts/run_sealed_cases.py \
  --workspace /path/to/repo \
  --fresh-dir /path/to/fresh-cases
```

Auto-discovers pinned digests from `<workspace>/check-runner.lock` or `image_digest.json` (or pass `--image <ref@sha256:...>` / `--lockfile <path>`). Supports sharded manifests (`tests/manifest.d/*.json`), standard cases (`tests/cases/**/*.json`, fallback `cases/**/*.json`), Go Stage-1 (`--go-pkg`), Rust Stage-1 (`--rust-bin`), script commands (`--cmd` or `harness/config.json`), and `--record-baseline`.

### 3. Run Local Preflight Checks (One Command)

```bash
./scripts/run_check_runner.sh \
  --image "$(jq -r .pinned_ref image_digest.json)" \
  --workspace /path/to/repo
```

Pass `--pr-kind design --ban-stub-err-not-implemented` to enforce the G3 design smoke-test ban. Floating tags (e.g. `--image contribute-sh/check-runner:simplified`) are rejected with exit code `2`.

### 4. Run Live Docker Self-Verification

```bash
python3 verify_runner.py
```

Verifies digest pinning & floating-tag rejection, Python/Go/Rust positive controls (`Stage 1 -> Stage 3` `:ro` binary + `/runner/check-all.sh`), all 16 adversarial regressions, **G3** `ErrNotImplemented` ban, **G8** failure-first extraction with 100+ lines of trailing passing output, **4 live `run_sealed_cases.py` sealed black-box checks**, and **0 dangling containers**, writing `verification_results.json`.

