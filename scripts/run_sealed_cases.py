#!/usr/bin/env python3
"""
Host-driven Stage-1 offline build -> Stage-3 ephemeral per-case `:ro` sealed black-box runner
for contribute-sh/check-runner.

Security & Sealing Guarantees:
1. Enforces immutable `@sha256` image digest pinning via `verify_pinned_image`
   (strictly rejects floating tags with exit code 2).
2. Runs Stage 0 static gate strictly on the HOST before any build or execution
   (unless `--skip-stage0` is explicitly passed).
3. CRITICAL SEALING INVARIANT (Answer-Exfiltration Prevention):
   - NEVER mounts `tests/`, `tests/cases/`, `tests/fresh/`, `tests/manifest.d/`, `cases/`,
     `spec/`, `.git/`, `harness/`, `manifest.json`, or any `--fresh-dir`/`--fresh-file`
     inside EITHER the Stage-1 build container OR the Stage-3 per-case container.
   - Stages a sanitized symlink-free copy of the workspace (preserving `VERSION`, `go.mod`,
     `Cargo.toml`, `bin/`, `src/`, `pkg/`, `cmd/`, etc., and executable bits).
   - For Go/Rust targets, Stage 1 compiles offline with `--tmpfs /build:rw,exec,nosuid,nodev,size=256m`
     and exports ONLY the flat `0555` binary (plus `VERSION` if present) into a clean `/app:ro` dir.
   - For Python/script commands, Stage 3 mounts ONLY the sanitized copy at `/app:ro` (never `/workspace`).
4. Every Stage-3 case executes in a fresh ephemeral container with ALL mandatory hardening flags:
     --init --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
     --pids-limit=256 --memory=512m --memory-swap=512m --cpus=1
     --tmpfs /tmp:rw,noexec,nosuid,size=128m --tmpfs /scratch:rw,noexec,nosuid,size=64m
     --user 10001:10001 --entrypoint ""
   ensuring `ppid == 1`, direct argv (no shell), stdin-only input, host-side stdout/stderr/exit
   comparison, and unconditional container removal in `finally:`.
5. Emits G8 Failure-First JSON with `"failing_cases"` strictly FIRST and `"formatted_summary"`
   putting failing cases + `got != want` diffs at the top and passing counts last.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from runner.check_runner import (  # noqa: E402
    _inspect_container_state,
    _kill_container,
    _rm_container,
    verify_pinned_image,
)
from runner.stage0_gate import run_stage0_gate  # noqa: E402

# H-2 host safety ceilings (prevent host RAM OOM and timeout exhaustion from untrusted PRs).
MAX_CASE_TIMEOUT_SECONDS = 30.0
MAX_BUILD_TIMEOUT_SECONDS = 300.0
MAX_STREAM_BYTES = 2 * 1024 * 1024
MAX_STAGE1_BINARY_BYTES = 64 * 1024 * 1024


# Top-level directories/files NEVER copied into Stage-1 or Stage-3 containers (sealing invariant).
EXCLUDED_TOP_DIRS = frozenset({
    "tests",
    "cases",
    "spec",
    ".git",
    ".github",
    "harness",
    "fresh",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "target",
    "node_modules",
})

EXCLUDED_TOP_FILES = frozenset({
    "manifest.json",
    "check-runner.lock",
    "baseline.json",
})

EXCLUDED_ANY_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "node_modules",
})

SAFE_TARGET_RE = re.compile(r"^[a-zA-Z0-9._/@+-]+$")
MAX_VALUE_PREVIEW_CHARS = 2048
MAX_DIFF_PREVIEW_CHARS = 400


@dataclass
class DiscoveredCase:
    case_id: str
    source: str  # "standard" | "fresh"
    clause: str
    path: Path | None
    args: list[str]
    stdin: str
    want_stdout: str
    want_exit: int
    want_stderr: str | None
    parse_error: str | None = None


@dataclass
class CaseExecutionResult:
    case_id: str
    source: str
    clause: str
    status: str  # "pass" | "fail" | "error"
    failure_entry: dict[str, Any] | None = None


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [truncated {len(text) - limit} chars]"


def _safe_rmtree(path: Path) -> None:
    if not path.exists():
        return
    for root, dirs, files in os.walk(path, topdown=True):
        try:
            os.chmod(root, 0o755)
        except OSError:
            pass
        for d in dirs:
            try:
                os.chmod(os.path.join(root, d), 0o755)
            except OSError:
                pass
        for f in files:
            try:
                os.chmod(os.path.join(root, f), 0o644)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def extract_ref_from_file(path: Path) -> str:
    if not path.is_file():
        raise ValueError(f"Lockfile does not exist: {path}")
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"Failed to parse JSON lockfile {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"JSON lockfile must be an object: {path}")
        ref = str(data.get("pinned_ref") or data.get("image_id") or data.get("canonical_pinned_ref") or "").strip()
        if not ref:
            raise ValueError(f"JSON lockfile missing pinned_ref/image_id: {path}")
        return ref

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^(?:CHECK_RUNNER_IMAGE|IMAGE_REF|IMAGE|image)\s*=\s*", "", line)
        line = line.strip().strip('"').strip("'").strip()
        if line:
            return line
    raise ValueError(f"Lockfile contained no image reference: {path}")


def resolve_image_ref(workspace: Path, image_arg: str, lockfile_arg: str) -> str:
    if image_arg.strip():
        return image_arg.strip()
    if lockfile_arg.strip():
        return extract_ref_from_file(Path(lockfile_arg))
    env_ref = os.environ.get("CHECK_RUNNER_IMAGE", "").strip()
    if env_ref:
        return env_ref
    ws_lock = workspace / "check-runner.lock"
    if ws_lock.is_file():
        return extract_ref_from_file(ws_lock)
    default_digest = REPO_ROOT / "image_digest.json"
    if default_digest.is_file():
        return extract_ref_from_file(default_digest)
    raise ValueError(
        "No check-runner image reference provided. Pass --image <ref@sha256:...>, "
        "--lockfile <path>, set CHECK_RUNNER_IMAGE, or provide check-runner.lock / image_digest.json."
    )


def _load_harness_config(workspace: Path, config_path: Path | None = None) -> dict[str, Any]:
    cfg_path = config_path if config_path is not None else (workspace / "harness" / "config.json")
    if cfg_path.is_symlink() or not cfg_path.is_file():
        return {}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _parse_case_file(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if path.is_symlink():
        return None, f"symlink forbidden in case file: {path.name}"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"cannot read/parse case JSON: {type(exc).__name__}: {exc}"
    if not isinstance(raw, dict):
        return None, "case JSON must be an object"

    args = raw.get("args", [])
    stdin = raw.get("stdin", "")
    if "stdout" not in raw:
        return None, "case JSON missing required 'stdout' field"
    want_stdout = raw["stdout"]
    want_exit = raw.get("exit", 0)
    want_stderr = raw.get("stderr", None)

    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return None, "case 'args' must be a list of strings"
    if not isinstance(stdin, str):
        return None, "case 'stdin' must be a string"
    if not isinstance(want_stdout, str):
        return None, "case 'stdout' must be a string"
    if not isinstance(want_exit, int) or isinstance(want_exit, bool):
        return None, "case 'exit' must be an integer"
    if want_stderr is not None and not isinstance(want_stderr, str):
        return None, "case 'stderr' must be a string or null"

    explicit_id = raw.get("id")
    if explicit_id is not None and (not isinstance(explicit_id, str) or not explicit_id.strip()):
        return None, "case 'id' must be a non-empty string when present"

    explicit_clause = raw.get("clause")
    if explicit_clause is not None and not isinstance(explicit_clause, str):
        return None, "case 'clause' must be a string when present"

    return {
        "id": explicit_id.strip() if isinstance(explicit_id, str) else None,
        "clause": explicit_clause.strip() if isinstance(explicit_clause, str) else None,
        "args": args,
        "stdin": stdin,
        "stdout": want_stdout,
        "exit": want_exit,
        "stderr": want_stderr,
    }, None


def discover_manifests_and_cases(
    workspace: Path,
    config: dict[str, Any],
    fresh_dirs: list[Path],
    fresh_files: list[Path],
    only_prefix: str = "",
) -> tuple[list[DiscoveredCase], dict[str, dict[str, Any]]]:
    """
    Discover sharded manifests (`tests/manifest.d/*.json`, fallback legacy `manifest.json`),
    standard cases (`tests/cases/**/*.json`, fallback legacy `cases/**/*.json`),
    and reviewer-authored fresh cases (`--fresh-dir` / `--fresh-file`).
    """
    workspace_root = workspace.resolve()
    clauses_meta: dict[str, dict[str, Any]] = {}
    case_to_clause: dict[str, str] = {}
    manifest_errors: list[DiscoveredCase] = []

    manifest_d = workspace / "tests" / "manifest.d"
    legacy_manifest = workspace / "manifest.json"

    if manifest_d.is_dir() and not manifest_d.is_symlink():
        for mf in sorted(manifest_d.glob("*.json")):
            try:
                if mf.is_symlink():
                    raise ValueError(f"symlink forbidden in manifest shard {mf.name}")
                if not mf.resolve().is_relative_to(workspace_root):
                    raise ValueError(f"manifest shard escapes workspace: {mf.name}")
                doc = json.loads(mf.read_text(encoding="utf-8"))
                if not isinstance(doc, dict):
                    raise ValueError("manifest shard must be a JSON object")
                clause = str(doc.get("clause") or mf.stem).strip()
                required = bool(doc.get("required", True))
                raw_cases = doc.get("cases", [])
                if isinstance(raw_cases, list):
                    cids = [str(c).strip() for c in raw_cases if str(c).strip()]
                elif isinstance(raw_cases, dict):
                    cids = [str(k).strip() for k in raw_cases.keys() if str(k).strip()]
                else:
                    raise ValueError("manifest 'cases' must be a list of case IDs")
            except Exception as exc:
                clause = mf.stem
                clauses_meta.setdefault(clause, {"required": True, "declared_cases": []})
                manifest_errors.append(
                    DiscoveredCase(
                        case_id=f"manifest/{mf.stem}",
                        source="standard",
                        clause=clause,
                        path=mf,
                        args=[],
                        stdin="",
                        want_stdout="",
                        want_exit=0,
                        want_stderr=None,
                        parse_error=f"invalid manifest shard {mf.name}: {exc}",
                    )
                )
                continue

            entry = clauses_meta.setdefault(clause, {"required": required, "declared_cases": []})
            entry["required"] = bool(entry["required"] or required)
            for cid in cids:
                if cid not in entry["declared_cases"]:
                    entry["declared_cases"].append(cid)
                case_to_clause[cid] = clause
    elif legacy_manifest.is_file() and not legacy_manifest.is_symlink():
        try:
            doc = json.loads(legacy_manifest.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("cases"), dict):
                excluded = set((doc.get("excluded") or {}).keys()) if isinstance(doc.get("excluded"), dict) else set()
                for cid, cl in doc["cases"].items():
                    cid_s = str(cid).strip()
                    cl_s = str(cl).strip()
                    if not cid_s or cid_s in excluded:
                        continue
                    entry = clauses_meta.setdefault(cl_s, {"required": True, "declared_cases": []})
                    if cid_s not in entry["declared_cases"]:
                        entry["declared_cases"].append(cid_s)
                    case_to_clause[cid_s] = cl_s
        except Exception:
            pass

    # Locate standard cases directory: tests/cases/ -> config cases_dir (strictly contained in workspace) -> legacy cases/
    std_cases_dir: Path | None = None
    if (workspace / "tests" / "cases").is_dir() and not (workspace / "tests" / "cases").is_symlink():
        std_cases_dir = workspace / "tests" / "cases"
    else:
        cfg_cases = config.get("cases_dir")
        if isinstance(cfg_cases, str) and cfg_cases.strip():
            cand_dir = workspace / cfg_cases.strip()
            if not cand_dir.is_symlink() and cand_dir.is_dir():
                resolved_cand = cand_dir.resolve()
                if resolved_cand.is_relative_to(workspace_root):
                    std_cases_dir = resolved_cand
        if std_cases_dir is None and (workspace / "cases").is_dir() and not (workspace / "cases").is_symlink():
            std_cases_dir = workspace / "cases"

    standard_cases: list[DiscoveredCase] = list(manifest_errors)
    found_std_ids: set[str] = set()

    if std_cases_dir is not None:
        for path in sorted(std_cases_dir.rglob("*.json")):
            if path.is_symlink() or not path.is_file():
                continue
            rel_id = path.relative_to(std_cases_dir).with_suffix("").as_posix()
            parsed, err = _parse_case_file(path)
            if err is not None or parsed is None:
                clause = case_to_clause.get(rel_id, rel_id.split("/", 1)[0] if "/" in rel_id else "default")
                found_std_ids.add(rel_id)
                standard_cases.append(
                    DiscoveredCase(
                        case_id=rel_id,
                        source="standard",
                        clause=clause,
                        path=path,
                        args=[],
                        stdin="",
                        want_stdout="",
                        want_exit=0,
                        want_stderr=None,
                        parse_error=err,
                    )
                )
                continue

            cid = parsed["id"] or rel_id
            clause = (
                case_to_clause.get(cid)
                or case_to_clause.get(rel_id)
                or parsed["clause"]
                or (cid.split("/", 1)[0] if "/" in cid else "default")
            )
            found_std_ids.add(cid)
            found_std_ids.add(rel_id)
            standard_cases.append(
                DiscoveredCase(
                    case_id=cid,
                    source="standard",
                    clause=clause,
                    path=path,
                    args=parsed["args"],
                    stdin=parsed["stdin"],
                    want_stdout=parsed["stdout"],
                    want_exit=parsed["exit"],
                    want_stderr=parsed["stderr"],
                )
            )

    # Flag any manifest-declared cases missing on disk (fail-closed)
    for clause, meta in sorted(clauses_meta.items()):
        for cid in meta["declared_cases"]:
            if cid not in found_std_ids:
                standard_cases.append(
                    DiscoveredCase(
                        case_id=cid,
                        source="standard",
                        clause=clause,
                        path=None,
                        args=[],
                        stdin="",
                        want_stdout="",
                        want_exit=0,
                        want_stderr=None,
                        parse_error=f"case declared in manifest for clause {clause!r} not found under cases directory",
                    )
                )

    standard_cases.sort(key=lambda c: c.case_id)

    # Discover fresh cases (--fresh-dir and --fresh-file)
    fresh_cases: list[DiscoveredCase] = []
    seen_ids: set[str] = {c.case_id for c in standard_cases}

    def _register_fresh(path: Path, default_id: str) -> None:
        parsed, err = _parse_case_file(path)
        if err is not None or parsed is None:
            cid = default_id
            if cid in seen_ids:
                idx = 2
                while f"{cid}#{idx}" in seen_ids:
                    idx += 1
                cid = f"{cid}#{idx}"
            seen_ids.add(cid)
            fresh_cases.append(
                DiscoveredCase(
                    case_id=cid,
                    source="fresh",
                    clause="fresh",
                    path=path,
                    args=[],
                    stdin="",
                    want_stdout="",
                    want_exit=0,
                    want_stderr=None,
                    parse_error=err,
                )
            )
            return

        cid = parsed["id"] or default_id
        if cid in seen_ids:
            idx = 2
            while f"{cid}#{idx}" in seen_ids:
                idx += 1
            cid = f"{cid}#{idx}"
        seen_ids.add(cid)
        clause = parsed["clause"] or "fresh"
        fresh_cases.append(
            DiscoveredCase(
                case_id=cid,
                source="fresh",
                clause=clause,
                path=path,
                args=parsed["args"],
                stdin=parsed["stdin"],
                want_stdout=parsed["stdout"],
                want_exit=parsed["exit"],
                want_stderr=parsed["stderr"],
            )
        )

    for fdir in fresh_dirs:
        for path in sorted(fdir.rglob("*.json")):
            if not path.is_file():
                continue
            rel_no_ext = path.relative_to(fdir).with_suffix("").as_posix()
            _register_fresh(path, f"fresh/{rel_no_ext}")

    for ffile in fresh_files:
        _register_fresh(ffile, f"fresh/{ffile.stem}")

    fresh_cases.sort(key=lambda c: c.case_id)

    all_cases = standard_cases + fresh_cases
    if only_prefix:
        all_cases = [c for c in all_cases if c.case_id.startswith(only_prefix)]

    return all_cases, clauses_meta


def stage_sanitized_workspace(workspace: Path, extra_exclude_paths: list[Path]) -> Path:
    """
    Create a host-owned sanitized copy of `workspace` that NEVER contains `tests/`, `cases/`,
    `spec/`, `.git/`, `.github/`, `harness/`, `fresh/`, `manifest.json`, `check-runner.lock`,
    `baseline.json`, `*_test.go`, any `--fresh-dir`/`--fresh-file`, or symlinks.

    Preserves `VERSION`, `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`, `bin/`, `src/`, `pkg/`,
    `cmd/`, etc., with world-readable/executable permissions so container uid=10001 can read/run
    under `:ro` mount.
    """
    workspace = workspace.resolve()
    excluded_resolved = {p.resolve() for p in extra_exclude_paths}
    stage_dir = Path(tempfile.mkdtemp(prefix="cr_sealed_src_"))
    os.chmod(stage_dir, 0o755)

    def _is_under_extra_excluded(p: Path) -> bool:
        try:
            rp = p.resolve()
        except OSError:
            return True
        for ex in excluded_resolved:
            if rp == ex or ex in rp.parents:
                return True
        return False

    for dirpath, dirnames, filenames in os.walk(workspace, topdown=True, followlinks=False):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(workspace)
        is_root = rel_dir == Path(".")

        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dp = cur / d
            if dp.is_symlink():
                continue
            if is_root and d in EXCLUDED_TOP_DIRS:
                continue
            if d in EXCLUDED_ANY_DIRS:
                continue
            if _is_under_extra_excluded(dp):
                continue
            kept_dirs.append(d)
            dst_d = stage_dir / rel_dir / d
            dst_d.mkdir(parents=True, exist_ok=True)
            os.chmod(dst_d, 0o755)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fp = cur / fname
            if fp.is_symlink() or not fp.is_file():
                continue
            if is_root and fname in EXCLUDED_TOP_FILES:
                continue
            if fname.endswith("_test.go"):
                continue
            if _is_under_extra_excluded(fp):
                continue

            dst_f = stage_dir / rel_dir / fname
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fp, dst_f)

            src_mode = fp.stat().st_mode
            is_exec = bool(src_mode & 0o111)
            if not is_exec and rel_dir.parts[:1] == ("bin",):
                try:
                    with fp.open("rb") as fh:
                        if fh.read(2) == b"#!":
                            is_exec = True
                except OSError:
                    pass
            os.chmod(dst_f, 0o555 if is_exec else 0o644)

    return stage_dir


def resolve_execution_target(
    workspace: Path,
    config: dict[str, Any],
    go_pkg_arg: str,
    rust_bin_arg: str,
    cmd_arg: str,
) -> tuple[str, Any]:
    """
    Resolve execution mode:
      - ("go", "<pkg>")     -> Stage 1 offline Go build -> Stage 3 /app/app_bin (:ro)
      - ("rust", "<bin>")   -> Stage 1 offline Rust build -> Stage 3 /app/app_bin (:ro)
      - ("cmd", [argv...])  -> Stage 3 sanitized /app:ro direct argv execution
    """
    explicit_count = sum(1 for x in (go_pkg_arg.strip(), rust_bin_arg.strip(), cmd_arg.strip()) if x)
    if explicit_count > 1:
        raise ValueError("Specify at most one of --go-pkg, --rust-bin, or --cmd")

    if go_pkg_arg.strip():
        pkg = go_pkg_arg.strip()
        if not SAFE_TARGET_RE.match(pkg) or ".." in pkg.split("/"):
            raise ValueError(f"Invalid --go-pkg target: {pkg!r}")
        return "go", pkg

    if rust_bin_arg.strip():
        rbin = rust_bin_arg.strip()
        if not SAFE_TARGET_RE.match(rbin) or "/" in rbin or ".." in rbin:
            raise ValueError(f"Invalid --rust-bin target: {rbin!r}")
        return "rust", rbin

    if cmd_arg.strip():
        try:
            parsed = json.loads(cmd_arg)
        except json.JSONDecodeError as exc:
            raise ValueError(f"--cmd must be a JSON array of strings: {exc}") from exc
        if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) and x for x in parsed):
            raise ValueError("--cmd must be a non-empty JSON array of non-empty strings")
        return "cmd", parsed

    # Fallback 1: harness/config.json
    if isinstance(config.get("go_pkg"), str) and config["go_pkg"].strip():
        pkg = config["go_pkg"].strip()
        if not SAFE_TARGET_RE.match(pkg) or ".." in pkg.split("/"):
            raise ValueError(f"Invalid harness/config.json go_pkg: {pkg!r}")
        return "go", pkg

    if isinstance(config.get("rust_bin"), str) and config["rust_bin"].strip():
        rbin = config["rust_bin"].strip()
        if not SAFE_TARGET_RE.match(rbin) or "/" in rbin or ".." in rbin:
            raise ValueError(f"Invalid harness/config.json rust_bin: {rbin!r}")
        return "rust", rbin

    cfg_cmd = config.get("command")
    if isinstance(cfg_cmd, list) and cfg_cmd and all(isinstance(x, str) and x for x in cfg_cmd):
        # Convert `go run ./cmd/foo` into offline Stage-1 Go build
        if len(cfg_cmd) == 3 and cfg_cmd[0] in ("go", "/usr/local/go/bin/go") and cfg_cmd[1] == "run":
            return "go", cfg_cmd[2]
        # If command references a missing binary like `bin/hello` in a Go repo with `cmd/hello/main.go`, build it in Stage 1
        first = cfg_cmd[0]
        if "/" in first and not first.startswith("/"):
            rel_bin = workspace / first.lstrip("./")
            if not rel_bin.exists() and (workspace / "go.mod").is_file():
                cand_go = workspace / "cmd" / Path(first).name / "main.go"
                if cand_go.is_file():
                    return "go", f"./cmd/{Path(first).name}"
        return "cmd", cfg_cmd

    # Fallback 2: auto-detect Go cmd/* -> Rust Cargo.toml -> bin/*
    if (workspace / "go.mod").is_file():
        cmd_dir = workspace / "cmd"
        if cmd_dir.is_dir():
            mains = sorted(cmd_dir.glob("*/main.go"))
            if mains:
                return "go", f"./cmd/{mains[0].parent.name}"
        if (workspace / "main.go").is_file():
            return "go", "."

    cargo_toml = workspace / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            manifest = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            bins = manifest.get("bin")
            if isinstance(bins, list) and bins and isinstance(bins[0], dict) and bins[0].get("name"):
                return "rust", str(bins[0]["name"])
            pkg_name = (manifest.get("package") or {}).get("name")
            if isinstance(pkg_name, str) and pkg_name.strip():
                return "rust", pkg_name.strip()
        except Exception as exc:
            raise ValueError(f"Failed to parse Cargo.toml for auto-detection: {exc}") from exc

    bin_dir = workspace / "bin"
    if bin_dir.is_dir():
        candidates = [
            p for p in sorted(bin_dir.iterdir())
            if not p.is_symlink() and p.is_file() and not p.name.startswith(".")
        ]
        if candidates:
            # Prefer executable files first
            execs = [p for p in candidates if p.stat().st_mode & 0o111]
            chosen = execs[0] if execs else candidates[0]
            first_line = ""
            try:
                with chosen.open("rb") as fh:
                    first_line = fh.readline(128).decode("utf-8", errors="ignore")
            except OSError:
                pass
            if chosen.suffix == ".py" or ("python" in first_line and first_line.startswith("#!")):
                return "cmd", ["python3", f"bin/{chosen.name}"]
            return "cmd", [f"bin/{chosen.name}"]

    raise ValueError(
        "Could not determine execution command. Pass --go-pkg, --rust-bin, or --cmd, "
        "provide harness/config.json, or include Go cmd/*/main.go, Cargo.toml, or bin/*."
    )


def normalize_container_cmd(raw_cmd: list[str]) -> list[str]:
    """Normalize host-relative executable paths for `/app:ro` execution with `--entrypoint ""`."""
    first, *rest = raw_cmd
    if "\x00" in first:
        raise ValueError("NUL byte forbidden in command")
    if "/" in first:
        if first.startswith("/"):
            norm = posixpath.normpath(first)
            if norm.startswith("/workspace"):
                raise ValueError(f"Command must not reference /workspace: {first!r}")
            resolved_first = norm
        else:
            p = first.replace("\\", "/")
            while p.startswith("./"):
                p = p[2:]
            if any(seg == ".." for seg in p.split("/")):
                raise ValueError(f"Parent traversal forbidden in command: {first!r}")
            resolved_first = posixpath.normpath(f"/app/{p}")
    else:
        resolved_first = first
    return [resolved_first, *rest]


def _hardened_docker_prefix(container_name: str, interactive: bool = False) -> list[str]:
    cmd = ["docker", "run", "--name", container_name]
    if interactive:
        cmd.append("-i")
    cmd.extend([
        "--init",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=512m",
        "--memory-swap=512m",
        "--cpus=1",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m",
        "--tmpfs", "/scratch:rw,noexec,nosuid,size=64m",
        "--user", "10001:10001",
        "-e", "PYTHONSAFEPATH=1",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "HOME=/scratch",
        "-e", "TMPDIR=/tmp",
        "-e", "GOPROXY=off",
        "-e", "GOSUMDB=off",
        "-e", "CGO_ENABLED=0",
        "-e", "RUSTFLAGS=-C linker-features=-lld",
    ])
    return cmd


def _communicate_bounded(
    proc: subprocess.Popen[bytes],
    stdin_bytes: bytes | None,
    timeout_sec: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    container_name: str,
) -> tuple[bytes, bytes, int | None, bool, bool]:
    """Read stdout/stderr incrementally with strict per-stream byte caps (H-2 host OOM protection)."""
    out_buf = bytearray()
    err_buf = bytearray()
    overflow = threading.Event()
    timed_out = False

    def _writer() -> None:
        if proc.stdin is None:
            return
        try:
            if stdin_bytes:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def _reader(stream: Any, target: bytearray, limit: int) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                if len(target) + len(chunk) > limit:
                    keep = max(0, limit - len(target))
                    if keep:
                        target.extend(chunk[:keep])
                    overflow.set()
                    _kill_container(container_name)
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
                target.extend(chunk)
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t_in = threading.Thread(target=_writer, daemon=True)
    t_out = threading.Thread(target=_reader, args=(proc.stdout, out_buf, max_stdout_bytes), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, err_buf, max_stderr_bytes), daemon=True)
    t_in.start()
    t_out.start()
    t_err.start()

    try:
        rc: int | None = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_container(container_name)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            rc = proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            rc = proc.returncode

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    t_in.join(timeout=1.0)
    return bytes(out_buf), bytes(err_buf), rc, timed_out, overflow.is_set()


def run_stage1_offline_build(
    pinned_image_ref: str,
    sanitized_dir: Path,
    workspace: Path,
    mode: str,
    target: str,
    build_timeout_sec: float = 60.0,
) -> tuple[Path | None, str | None]:
    """
    Compile Go or Rust binary offline inside a hardened Stage-1 container from the sanitized
    workspace copy (ZERO tests/cases/spec/.git/manifest mounted, ZERO writable host bind mounts!).
    Streams ONLY the flat binary out over stdout (capped at MAX_STAGE1_BINARY_BYTES) into a
    fresh host-owned `runtime_dir` (0555 binary + optional VERSION) for Stage-3 `/app:ro` mounting.
    """
    build_cname = f"cr-sealed-bld-{uuid.uuid4().hex[:10]}"
    eff_timeout = min(max(1.0, float(build_timeout_sec)), MAX_BUILD_TIMEOUT_SECONDS)

    cmd = _hardened_docker_prefix(build_cname, interactive=False)
    cmd.extend([
        "--tmpfs", "/build:rw,exec,nosuid,nodev,size=256m",
        "-v", f"{sanitized_dir}:/workspace:ro",
    ])

    if mode == "go":
        cmd.extend([
            "-e", "GOCACHE=/build/gocache",
            "-e", "GOPATH=/build/gopath",
            "-e", "GOTMPDIR=/build/gotmp",
            pinned_image_ref,
            "-c",
            (
                "mkdir -p /build/gocache /build/gopath /build/gotmp && "
                'cd /workspace && /usr/local/go/bin/go build -trimpath -buildvcs=false -o /build/app_bin "$1" 1>&2 && '
                "cat /build/app_bin"
            ),
            "stage1-build",
            target,
        ])
    elif mode == "rust":
        lock_flag = "--locked" if (sanitized_dir / "Cargo.lock").is_file() else ""
        cmd.extend([
            "-e", "CARGO_TARGET_DIR=/build/target",
            "-e", "CARGO_HOME=/build/cargo",
            pinned_image_ref,
            "-c",
            (
                "mkdir -p /build/target /build/cargo && "
                f'cd /workspace && /usr/local/rust/bin/cargo build --offline {lock_flag} --bin "$1" 1>&2 && '
                'cat "/build/target/debug/$1"'
            ),
            "stage1-build",
            target,
        ])
    else:
        return None, f"unsupported Stage-1 build mode: {mode}"

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        bin_bytes, err_bytes, rc, timed_out, overflowed = _communicate_bounded(
            proc=proc,
            stdin_bytes=None,
            timeout_sec=eff_timeout,
            max_stdout_bytes=MAX_STAGE1_BINARY_BYTES,
            max_stderr_bytes=MAX_STREAM_BYTES,
            container_name=build_cname,
        )
    finally:
        _rm_container(build_cname)

    if timed_out:
        return None, f"Stage-1 {mode} build timed out after {eff_timeout:g}s"
    if overflowed:
        return None, f"Stage-1 {mode} build exceeded output/binary size ceiling ({MAX_STAGE1_BINARY_BYTES} bytes)"
    if rc != 0 or not bin_bytes:
        detail = err_bytes.decode("utf-8", errors="replace").strip()
        return None, f"Stage-1 {mode} build failed (rc={rc}): {_clip(detail, 800)}"

    # Write ONLY flat 0555 binary (+ VERSION if present) into clean host-owned Stage-3 runtime dir
    runtime_dir = Path(tempfile.mkdtemp(prefix="cr_sealed_app_"))
    os.chmod(runtime_dir, 0o755)
    dst_bin = runtime_dir / "app_bin"
    dst_bin.write_bytes(bin_bytes)
    os.chmod(dst_bin, 0o555)

    version_file = workspace / "VERSION"
    if version_file.is_file() and not version_file.is_symlink():
        dst_ver = runtime_dir / "VERSION"
        shutil.copyfile(version_file, dst_ver)
        os.chmod(dst_ver, 0o444)

    return runtime_dir, None


def run_single_sealed_case(
    pinned_image_ref: str,
    runtime_dir: Path,
    exec_cmd: list[str],
    case: DiscoveredCase,
    timeout_sec: float,
) -> CaseExecutionResult:
    """
    Execute ONE case in a fresh ephemeral Stage-3 container (`ppid == 1` via `--init --entrypoint ""`).
    Mounts ONLY `runtime_dir` at `/app:ro`. Passes ONLY direct argv and stdin.
    Evaluates stdout/stderr/exit strictly on the host with bounded stream capture and removes container in `finally:`.
    """
    if case.parse_error is not None:
        err = case.parse_error
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="error",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "error",
                "reason": "case_error",
                "got": err,
                "want": "valid case JSON",
                "diff": f"got {err!r} != want 'valid case JSON'",
            },
        )

    cname = f"cr-sealed-{uuid.uuid4().hex[:10]}"
    cmd = _hardened_docker_prefix(cname, interactive=True)
    cmd.extend([
        "-v", f"{runtime_dir}:/app:ro",
        "-w", "/app",
        "--entrypoint", "",
        pinned_image_ref,
        *exec_cmd,
        *case.args,
    ])

    stdin_bytes = case.stdin.encode("utf-8")
    timed_out = False
    overflowed = False
    oom_killed = False
    rc: int | None = None
    out_bytes = b""
    err_bytes = b""

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        out_bytes, err_bytes, rc, timed_out, overflowed = _communicate_bounded(
            proc=proc,
            stdin_bytes=stdin_bytes,
            timeout_sec=timeout_sec,
            max_stdout_bytes=MAX_STREAM_BYTES,
            max_stderr_bytes=MAX_STREAM_BYTES,
            container_name=cname,
        )

        insp_rc, oom_killed = _inspect_container_state(cname)
        if insp_rc is not None:
            rc = insp_rc
    except OSError as exc:
        err_msg = f"container execution error: {type(exc).__name__}: {exc}"
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="error",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "error",
                "reason": "runner_error",
                "got": err_msg,
                "want": f"exit={case.want_exit}",
                "diff": f"got {err_msg!r} != want exit={case.want_exit}",
            },
        )
    finally:
        _rm_container(cname)

    actual_out = (out_bytes or b"").decode("utf-8", errors="replace")
    actual_err = (err_bytes or b"").decode("utf-8", errors="replace")

    if overflowed:
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="fail",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "fail",
                "reason": "output_limit_exceeded",
                "got": f"output exceeded {MAX_STREAM_BYTES} bytes",
                "want": f"exit={case.want_exit}",
                "diff": f"got output>{MAX_STREAM_BYTES}B != want bounded output",
            },
        )

    if oom_killed:
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="fail",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "fail",
                "reason": "oom_killed",
                "got": f"OOMKilled (exit={rc})",
                "want": f"exit={case.want_exit}",
                "diff": f"got 'OOMKilled (exit={rc})' != want 'exit={case.want_exit}'",
            },
        )

    if timed_out:
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="fail",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "fail",
                "reason": "timeout",
                "got": f"timeout after {timeout_sec:g}s",
                "want": f"exit={case.want_exit}",
                "diff": f"got 'timeout after {timeout_sec:g}s' != want 'exit={case.want_exit}'",
            },
        )

    if rc != case.want_exit:
        got_repr = repr(rc)
        want_repr = repr(case.want_exit)
        diff = f"exit: got {got_repr} != want {want_repr}"
        if actual_out != case.want_stdout:
            diff += f"; stdout: got {_clip(actual_out, MAX_DIFF_PREVIEW_CHARS)!r} != want {_clip(case.want_stdout, MAX_DIFF_PREVIEW_CHARS)!r}"
        if actual_err.strip():
            diff += f"; stderr: {_clip(actual_err.strip(), 200)!r}"
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="fail",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "fail",
                "reason": "exit_mismatch",
                "got": rc,
                "want": case.want_exit,
                "diff": diff,
            },
        )

    if actual_out != case.want_stdout:
        got_preview = _clip(actual_out, MAX_VALUE_PREVIEW_CHARS)
        want_preview = _clip(case.want_stdout, MAX_VALUE_PREVIEW_CHARS)
        diff = f"got {_clip(actual_out, MAX_DIFF_PREVIEW_CHARS)!r} != want {_clip(case.want_stdout, MAX_DIFF_PREVIEW_CHARS)!r}"
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="fail",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "fail",
                "reason": "stdout_mismatch",
                "got": got_preview,
                "want": want_preview,
                "diff": diff,
            },
        )

    if case.want_stderr is not None and actual_err != case.want_stderr:
        got_preview = _clip(actual_err, MAX_VALUE_PREVIEW_CHARS)
        want_preview = _clip(case.want_stderr, MAX_VALUE_PREVIEW_CHARS)
        diff = f"stderr: got {_clip(actual_err, MAX_DIFF_PREVIEW_CHARS)!r} != want {_clip(case.want_stderr, MAX_DIFF_PREVIEW_CHARS)!r}"
        return CaseExecutionResult(
            case_id=case.case_id,
            source=case.source,
            clause=case.clause,
            status="fail",
            failure_entry={
                "id": case.case_id,
                "source": case.source,
                "clause": case.clause,
                "status": "fail",
                "reason": "stderr_mismatch",
                "got": got_preview,
                "want": want_preview,
                "diff": diff,
            },
        )

    return CaseExecutionResult(
        case_id=case.case_id,
        source=case.source,
        clause=case.clause,
        status="pass",
    )


def build_g8_formatted_summary(
    passed: bool,
    stage: str,
    summary: dict[str, int],
    failing_cases: list[dict[str, Any]],
    stage0_dict: dict[str, Any] | None = None,
    build_error: str | None = None,
) -> str:
    """
    Build G8 failure-first text summary: failing cases (and Stage 0 / Stage 1 errors) ALWAYS
    appear at the very top with exact `got != want` diffs; compact passing counts appear strictly LAST.
    """
    status_str = "PASS" if passed else "FAIL"
    lines: list[str] = [
        f"[FAILURE-FIRST SUMMARY] runner=sealed-cases stage={stage} status={status_str} "
        f"failed={summary['failed']} errors={summary['errors']} skipped={summary['skipped']} "
        f"passed={summary['passed']}/{summary['total']} "
        f"(standard={summary['standard_passed']}/{summary['standard_total']} "
        f"fresh={summary['fresh_passed']}/{summary['fresh_total']})"
    ]

    if stage == "stage0" and stage0_dict and stage0_dict.get("violations"):
        lines.append("")
        lines.append("STAGE 0 STATIC GATE VIOLATIONS (SURFACED FIRST):")
        for idx, v in enumerate(stage0_dict["violations"], start=1):
            loc = f"{v['file']}:{v['line']}" if v.get("line") else v["file"]
            lines.append(f"  [{idx}] [{v['rule']}] {loc}: {v['detail']}")

    if build_error:
        lines.append("")
        lines.append("STAGE 1 BUILD ERROR (SURFACED FIRST):")
        lines.append(f"  {build_error}")

    if failing_cases:
        lines.append("")
        lines.append("FAILING CASES (SURFACED FIRST):")
        for idx, fc in enumerate(failing_cases, start=1):
            lines.append(
                f"  [{idx}] {fc['status'].upper()} ({fc['source']}) {fc['id']} "
                f"[clause={fc['clause']}] ({fc['reason']}):"
            )
            lines.append(f"      {fc['diff']}")

    lines.append("")
    lines.append(
        f"PASSING SUMMARY: {summary['passed']}/{summary['total']} passed "
        f"(standard={summary['standard_passed']}/{summary['standard_total']}, "
        f"fresh={summary['fresh_passed']}/{summary['fresh_total']}; "
        "verbose passing case output omitted so failure diffs stay at top)"
    )
    return "\n".join(lines)


def build_report(
    failing_cases: list[dict[str, Any]],
    passed: bool,
    stage: str,
    image_digest: str,
    summary: dict[str, int],
    cases_map: dict[str, str],
    clauses_map: dict[str, dict[str, Any]],
    stage0_dict: dict[str, Any] | None,
    build_error: str | None = None,
) -> dict[str, Any]:
    """
    Construct the G8 Failure-First JSON report with EXACT key insertion order:
    `failing_cases` FIRST, then `passed`, `stage`, `image_digest`, `summary`,
    `cases`, `clauses`, `stage0`, `formatted_summary`.
    """
    formatted_summary = build_g8_formatted_summary(
        passed=passed,
        stage=stage,
        summary=summary,
        failing_cases=failing_cases,
        stage0_dict=stage0_dict,
        build_error=build_error,
    )
    return {
        "failing_cases": failing_cases,
        "passed": passed,
        "stage": stage,
        "image_digest": image_digest,
        "summary": summary,
        "cases": cases_map,
        "clauses": clauses_map,
        "stage0": stage0_dict,
        "formatted_summary": formatted_summary,
    }


def _emit_report(report: dict[str, Any], out_path: str, quiet: bool) -> None:
    # NEVER pass sort_keys=True so `"failing_cases"` remains strictly FIRST!
    payload = json.dumps(report, indent=2) + "\n"
    if out_path:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(payload, encoding="utf-8")
    if not quiet:
        sys.stdout.write(payload)
        sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Host-driven Stage-1 offline build -> Stage-3 ephemeral per-case :ro sealed black-box runner"
    )
    parser.add_argument("--workspace", default=".", help="Target workspace directory (default: .)")
    parser.add_argument("--image", default="", help="Digest-pinned OCI image reference (<ref>@sha256:...)")
    parser.add_argument(
        "--lockfile",
        default="",
        help="Lockfile path (check-runner.lock or image_digest.json)",
    )
    parser.add_argument(
        "--fresh-dir",
        action="append",
        default=[],
        help="Repeatable directory containing reviewer-authored fresh case *.json files",
    )
    parser.add_argument(
        "--fresh-file",
        action="append",
        default=[],
        help="Repeatable reviewer-authored fresh case .json file",
    )
    parser.add_argument("--only", default="", help="Run only cases whose ID starts with this prefix")
    parser.add_argument("--go-pkg", default="", help="Optional Go Stage-1 build target (e.g. ./cmd/hello)")
    parser.add_argument("--rust-bin", default="", help="Optional Rust Stage-1 build target name")
    parser.add_argument(
        "--cmd",
        default="",
        help='Optional command override as JSON array (e.g. \'["python3", "bin/hello"]\')',
    )
    parser.add_argument(
        "--config",
        default="",
        help="Optional trusted harness/config.json path (e.g. from base_sha) overriding workspace harness/config.json",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Per-case timeout in seconds (default: harness/config.json timeout_seconds or 10.0; capped at 30.0s)",
    )
    parser.add_argument(
        "--pr-kind",
        default="build",
        choices=["build", "design", "shape", "upkeep", "reverts", "amendment", "test_defect_amendment"],
        help="PR kind controlling Stage 0 protected paths and G3 rules (default: build)",
    )
    parser.add_argument("--changed-files", default="", help="Comma-separated changed file paths for Stage 0")
    parser.add_argument("--allowed-paths", default="", help="Comma-separated allowed path prefixes for Stage 0")
    parser.add_argument(
        "--ban-stub-err-not-implemented",
        action="store_true",
        help="Enable G3 design smoke-test ban on runtime ErrNotImplemented in *_test.go",
    )
    parser.add_argument("--skip-stage0", action="store_true", help="Skip host Stage 0 static gate")
    parser.add_argument("--out", default="", help="Optional JSON report output file path")
    parser.add_argument("--quiet", action="store_true", help="Suppress JSON report on stdout")
    parser.add_argument(
        "--record-baseline",
        action="store_true",
        help="Exit 0 after writing JSON even if unbuilt-clause cases fail",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=4,
        help="Max concurrent ephemeral Stage-3 containers (default: 4; results are deterministically ordered)",
    )
    parser.add_argument(
        "--build-timeout",
        type=float,
        default=60.0,
        help="Stage-1 offline build timeout in seconds (default: 60.0; capped at 300.0s)",
    )
    ns = parser.parse_args(argv)

    workspace = Path(ns.workspace).resolve()
    if not workspace.is_dir():
        print(f"ERROR: Workspace directory does not exist: {workspace}", file=sys.stderr)
        return 2

    fresh_dirs: list[Path] = []
    for d in ns.fresh_dir:
        raw_d = Path(d)
        if raw_d.is_symlink():
            print(f"ERROR: --fresh-dir cannot be a symlink: {d}", file=sys.stderr)
            return 2
        p = raw_d.resolve()
        if not p.is_dir():
            print(f"ERROR: --fresh-dir does not exist or is not a directory: {d}", file=sys.stderr)
            return 2
        fresh_dirs.append(p)

    fresh_files: list[Path] = []
    for f in ns.fresh_file:
        raw_f = Path(f)
        if raw_f.is_symlink():
            print(f"ERROR: --fresh-file cannot be a symlink: {f}", file=sys.stderr)
            return 2
        p = raw_f.resolve()
        if not p.is_file():
            print(f"ERROR: --fresh-file does not exist or is not a file: {f}", file=sys.stderr)
            return 2
        fresh_files.append(p)

    # 1. Resolve & strictly verify immutable @sha256 digest pinning (reject floating tags with exit 2!)
    try:
        image_ref = resolve_image_ref(workspace, ns.image, ns.lockfile)
        resolved_digest = verify_pinned_image(image_ref)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3

    cfg_override = Path(ns.config) if ns.config.strip() else None
    if cfg_override is not None and (cfg_override.is_symlink() or not cfg_override.is_file()):
        print(f"ERROR: --config must be a regular non-symlink file: {ns.config}", file=sys.stderr)
        return 2
    config = _load_harness_config(workspace, config_path=cfg_override)
    if ns.timeout is not None:
        timeout_sec = float(ns.timeout)
    elif "timeout_seconds" in config:
        timeout_sec = min(float(config["timeout_seconds"]), MAX_CASE_TIMEOUT_SECONDS)
    else:
        timeout_sec = 10.0
    if timeout_sec <= 0 or timeout_sec > MAX_CASE_TIMEOUT_SECONDS:
        print(
            f"ERROR: --timeout must be in (0, {MAX_CASE_TIMEOUT_SECONDS:g}], got {timeout_sec}",
            file=sys.stderr,
        )
        return 2

    jobs = max(1, int(ns.jobs))

    # Discover manifests and cases on the HOST
    cases, clauses_meta = discover_manifests_and_cases(
        workspace=workspace,
        config=config,
        fresh_dirs=fresh_dirs,
        fresh_files=fresh_files,
        only_prefix=ns.only,
    )

    std_total = sum(1 for c in cases if c.source == "standard")
    fresh_total = sum(1 for c in cases if c.source == "fresh")
    empty_summary = {
        "total": len(cases),
        "passed": 0,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "standard_total": std_total,
        "standard_passed": 0,
        "fresh_total": fresh_total,
        "fresh_passed": 0,
    }
    empty_clauses = {
        cl: {
            "required": bool(meta["required"]),
            "passed": False,
            "total_cases": sum(1 for c in cases if c.source == "standard" and c.clause == cl),
            "passed_cases": 0,
        }
        for cl, meta in sorted(clauses_meta.items())
    }

    # 2. Stage 0 Static Gate (strictly on HOST before Stage 1 / Stage 3)
    stage0_dict: dict[str, Any] | None = None
    if not ns.skip_stage0:
        changed = [x.strip() for x in ns.changed_files.split(",") if x.strip()] if ns.changed_files else None
        allowed = [x.strip() for x in ns.allowed_paths.split(",") if x.strip()] if ns.allowed_paths else None
        s0 = run_stage0_gate(
            workspace_dir=workspace,
            changed_files=changed,
            allowed_paths=allowed,
            pr_kind=ns.pr_kind,
            ban_stub_err_not_implemented=ns.ban_stub_err_not_implemented,
        )
        stage0_dict = s0.to_dict()
        if not s0.passed:
            report = build_report(
                failing_cases=[],
                passed=False,
                stage="stage0",
                image_digest=resolved_digest,
                summary=empty_summary,
                cases_map={},
                clauses_map=empty_clauses,
                stage0_dict=stage0_dict,
            )
            _emit_report(report, ns.out, ns.quiet)
            return 1

    # 3. Resolve execution target & Stage-1 sanitized staging / offline compilation
    try:
        target_mode, target_val = resolve_execution_target(
            workspace=workspace,
            config=config,
            go_pkg_arg=ns.go_pkg,
            rust_bin_arg=ns.rust_bin,
            cmd_arg=ns.cmd,
        )
        exec_cmd = normalize_container_cmd(target_val) if target_mode == "cmd" else ["/app/app_bin"]
    except ValueError as exc:
        report = build_report(
            failing_cases=[],
            passed=False,
            stage="build",
            image_digest=resolved_digest,
            summary=empty_summary,
            cases_map={},
            clauses_map=empty_clauses,
            stage0_dict=stage0_dict,
            build_error=str(exc),
        )
        _emit_report(report, ns.out, ns.quiet)
        return 1

    sanitized_dir: Path | None = None
    runtime_dir: Path | None = None
    try:
        # Stage sanitized copy EXCLUDING tests/, cases/, spec/, .git/, harness/, manifest.json, fresh paths
        sanitized_dir = stage_sanitized_workspace(workspace, extra_exclude_paths=[*fresh_dirs, *fresh_files])

        if target_mode in ("go", "rust"):
            built_dir, build_err = run_stage1_offline_build(
                pinned_image_ref=image_ref,
                sanitized_dir=sanitized_dir,
                workspace=workspace,
                mode=target_mode,
                target=str(target_val),
                build_timeout_sec=float(ns.build_timeout),
            )
            if build_err is not None or built_dir is None:
                report = build_report(
                    failing_cases=[],
                    passed=False,
                    stage="build",
                    image_digest=resolved_digest,
                    summary=empty_summary,
                    cases_map={},
                    clauses_map=empty_clauses,
                    stage0_dict=stage0_dict,
                    build_error=build_err or "Stage-1 build produced no artifact",
                )
                _emit_report(report, ns.out, ns.quiet)
                return 1
            runtime_dir = built_dir
        else:
            runtime_dir = sanitized_dir

        # 4. Stage 3: Execute every case inside its own ephemeral `:ro` container
        results_by_idx: list[CaseExecutionResult | None] = [None] * len(cases)
        if jobs == 1 or len(cases) <= 1:
            for idx, c in enumerate(cases):
                results_by_idx[idx] = run_single_sealed_case(
                    pinned_image_ref=image_ref,
                    runtime_dir=runtime_dir,
                    exec_cmd=exec_cmd,
                    case=c,
                    timeout_sec=timeout_sec,
                )
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(jobs, len(cases))) as pool:
                future_to_idx = {
                    pool.submit(
                        run_single_sealed_case,
                        image_ref,
                        runtime_dir,
                        exec_cmd,
                        c,
                        timeout_sec,
                    ): idx
                    for idx, c in enumerate(cases)
                }
                for fut in concurrent.futures.as_completed(future_to_idx):
                    idx = future_to_idx[fut]
                    results_by_idx[idx] = fut.result()

        results = [r for r in results_by_idx if r is not None]
    finally:
        if runtime_dir is not None and runtime_dir != sanitized_dir:
            _safe_rmtree(runtime_dir)
        if sanitized_dir is not None:
            _safe_rmtree(sanitized_dir)

    # 5. Aggregate deterministic G8 failure-first report
    failing_cases: list[dict[str, Any]] = []
    cases_map: dict[str, str] = {}
    passed_count = 0
    failed_count = 0
    error_count = 0
    skipped_count = 0
    std_passed = 0
    fresh_passed = 0

    clause_stats: dict[str, dict[str, Any]] = {
        cl: {
            "required": bool(meta["required"]),
            "passed": False,
            "total_cases": 0,
            "passed_cases": 0,
        }
        for cl, meta in sorted(clauses_meta.items())
    }

    for r in results:
        cases_map[r.case_id] = r.status
        if r.status == "pass":
            passed_count += 1
            if r.source == "standard":
                std_passed += 1
            else:
                fresh_passed += 1
        elif r.status == "fail":
            failed_count += 1
            if r.failure_entry is not None:
                failing_cases.append(r.failure_entry)
        else:
            error_count += 1
            if r.failure_entry is not None:
                failing_cases.append(r.failure_entry)

        if r.source == "standard":
            cs = clause_stats.setdefault(
                r.clause,
                {"required": True, "passed": False, "total_cases": 0, "passed_cases": 0},
            )
            cs["total_cases"] += 1
            if r.status == "pass":
                cs["passed_cases"] += 1

    for cl, cs in clause_stats.items():
        cs["passed"] = cs["total_cases"] > 0 and cs["passed_cases"] == cs["total_cases"]

    # Sort clauses deterministically
    clauses_map = {cl: clause_stats[cl] for cl in sorted(clause_stats.keys())}

    summary = {
        "total": len(results),
        "passed": passed_count,
        "failed": failed_count,
        "errors": error_count,
        "skipped": skipped_count,
        "standard_total": std_total,
        "standard_passed": std_passed,
        "fresh_total": fresh_total,
        "fresh_passed": fresh_passed,
    }

    overall_passed = (
        len(results) > 0
        and failed_count == 0
        and error_count == 0
        and skipped_count == 0
    )

    report = build_report(
        failing_cases=failing_cases,
        passed=overall_passed,
        stage="exec",
        image_digest=resolved_digest,
        summary=summary,
        cases_map=cases_map,
        clauses_map=clauses_map,
        stage0_dict=stage0_dict,
    )
    _emit_report(report, ns.out, ns.quiet)

    if ns.record_baseline:
        return 0
    return 0 if overall_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
