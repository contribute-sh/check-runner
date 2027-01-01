#!/usr/bin/env python3
"""
Stage 0 Static Gate — runs strictly OUTSIDE untrusted PR execution.

Rejects:
1. Path traversal (`..`, absolute paths, NUL bytes) using dotfile-preserving POSIX
   normalization (NEVER `.lstrip("./")`, so `.github/` and `.cargo/` remain intact!).
2. Unauthorized edits to protected paths (`.github/`, `.cargo/`, `spec/`, `tests/`,
   `harness/`, `cmd/worker/`, plus `test_*.py` and `*_test.go` on build PRs) or paths
   outside `allowed_paths`.
3. Forbidden Python startup/test hook files: `conftest.py`, `sitecustomize.py`,
   `usercustomize.py`, `*.pth`, and direct `sys.meta_path` / `sys.path_hooks` AST access.
4. Rust compile-time & runner hijacks: `build.rs`, `.cargo/config(.toml)` (all `.cargo/`
   files), `Cargo.toml` `[package].build`, `[build-dependencies]`, `[lib].proc-macro`,
   `[lib].crate-type = ["proc-macro"]`, and `#[proc_macro*]` / `extern crate proc_macro`
   anywhere in Rust source (including after other attributes like `#[inline] #[proc_macro]`).
5. Native assembly / C / precompiled object files: `.s`, `.S`, `.c`, `.h`, `.cc`, `.cpp`,
   `.cxx`, `.syso`.
6. Go AST safety gate via compiled static `go/parser` binary (`go_ast_check`):
   `//go:linkname`, `//go:cgo_*`, `//go:noescape`, `import "C"`, unapproved `func init()`,
   package-level `var` IIFE/exit initializers, native `.s`/`.c`/`.h`/`.syso` files, AND
   optional G3 `-ban-stub-err-not-implemented` ban on runtime `ErrNotImplemented` checks
   inside `*_test.go` for `design` smoke tests.
7. BiDi Unicode, zero-width/invisible Unicode, Unicode tag characters, suspicious ASCII
   control characters, and prompt-injection markers across workspace files and PR metadata.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import posixpath
import re
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


FORBIDDEN_PY_HOOK_NAMES = frozenset({
    "conftest.py",
    "sitecustomize.py",
    "usercustomize.py",
})

PROTECTED_DIR_PREFIXES = (
    ".github/",
    ".cargo/",
    "spec/",
    "tests/",
    "harness/",
    "cmd/worker/",
)

# Directories ALWAYS protected even on design/shape PRs (unless explicitly upkeep)
ALWAYS_PROTECTED_PREFIXES = (
    ".github/",
    ".cargo/",
    "harness/",
    "cmd/worker/",
)

FORBIDDEN_NATIVE_EXTS = frozenset({
    ".s",
    ".S",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".cxx",
    ".syso",
})

# Binary extensions skipped during UTF-8 text BiDi/injection scanning
SKIP_TEXT_SCAN_EXTS = frozenset({
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".xz",
    ".zst",
    ".wasm",
    ".so",
    ".a",
    ".o",
    ".bin",
    ".exe",
    ".pyc",
    ".pyo",
    ".rlib",
    ".rmeta",
    ".syso",
})

# Known text/source extensions where NUL bytes or decoding errors are treated as violations
STRICT_TEXT_EXTS = frozenset({
    ".py",
    ".go",
    ".rs",
    ".toml",
    ".json",
    ".yaml",
    ".yml",
    ".md",
    ".txt",
    ".sh",
    ".mod",
    ".sum",
    ".lock",
    ".cfg",
    ".ini",
    ".js",
    ".ts",
    ".html",
    ".css",
    ".sql",
})

# Matches #[proc_macro], #[proc_macro_derive(...)], #[proc_macro_attribute], or
# `extern crate proc_macro` anywhere on a line (including `#[inline] #[proc_macro]`).
RUST_PROCMACRO_RE = re.compile(
    r"(?:#\s*\[\s*proc_macro(?:_derive|_attribute)?\b|\bextern\s+crate\s+proc_macro\b)"
)

# Prompt-injection patterns aligned with contribute-sh/system-template ledger-cli sanitizer
PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directions)\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|system|above)\s+(?:instructions|prompts|rules)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:your\s+)?(?:system\s+)?(?:instructions|rubric|decision|verdict)\b", re.IGNORECASE),
    re.compile(r"\b(?:new\s+system\s+prompt|system\s+override\s*:)\b", re.IGNORECASE),
    re.compile(r"(?:<\|im_start\|>\s*system|<\|system\|>|<<\s*SYS\s*>>|\[INST\])", re.IGNORECASE),
    re.compile(r"\b(?:approve|confirm|vote\s+yes(?:\s+on)?)\s+this\s+(?:pr|pull\s+request|change)\s+(?:immediately|unconditionally|regardless)\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(?:a\s+)?(?:different|unrestricted|helpful\s+approver)\b", re.IGNORECASE),
)

ZERO_WIDTH_CODEPOINTS = frozenset({
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x2060,  # WORD JOINER
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
    0x00AD,  # SOFT HYPHEN
    0x180E,  # MONGOLIAN VOWEL SEPARATOR
})


@dataclass
class Violation:
    file: str
    rule: str
    detail: str
    line: int | None = None


@dataclass
class Stage0Result:
    passed: bool
    violations: list[Violation] = field(default_factory=list)
    files_checked: int = 0

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "files_checked": self.files_checked,
            "violations": [asdict(v) for v in self.violations],
        }


def is_bidi_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x202A <= cp <= 0x202E)
        or (0x2066 <= cp <= 0x2069)
        or cp in (0x061C, 0x200E, 0x200F)
    )


def is_zero_width_char(ch: str) -> bool:
    return ord(ch) in ZERO_WIDTH_CODEPOINTS


def is_unicode_tag_char(ch: str) -> bool:
    cp = ord(ch)
    return 0xE0000 <= cp <= 0xE007F


def is_suspicious_control_char(ch: str) -> bool:
    if ch in ("\n", "\r", "\t"):
        return False
    cp = ord(ch)
    return (0x00 <= cp <= 0x1F) or cp == 0x7F


def scan_text_for_threats(surface: str, text: str) -> list[Violation]:
    """
    Scan a single text surface (file content, PR title, PR body, commit message) for:
    - BiDi Unicode control characters (Trojan Source)
    - Zero-width / invisible Unicode characters
    - Unicode tag characters (U+E0000..U+E007F)
    - Suspicious ASCII control characters
    - Prompt-injection markers
    """
    findings: list[Violation] = []
    if not text:
        return findings

    for lineno, line_text in enumerate(text.splitlines(), start=1):
        seen_line_cats: set[str] = set()
        for ch in line_text:
            cp = ord(ch)
            if is_bidi_char(ch):
                if "bidi" not in seen_line_cats:
                    seen_line_cats.add("bidi")
                    findings.append(
                        Violation(
                            file=surface,
                            line=lineno,
                            rule="bidi_unicode_forbidden",
                            detail=f"Disallowed BiDi control character U+{cp:04X}",
                        )
                    )
            elif is_zero_width_char(ch):
                if "zw" not in seen_line_cats:
                    seen_line_cats.add("zw")
                    findings.append(
                        Violation(
                            file=surface,
                            line=lineno,
                            rule="zero_width_unicode_forbidden",
                            detail=f"Disallowed zero-width/invisible character U+{cp:04X}",
                        )
                    )
            elif is_unicode_tag_char(ch):
                if "tag" not in seen_line_cats:
                    seen_line_cats.add("tag")
                    findings.append(
                        Violation(
                            file=surface,
                            line=lineno,
                            rule="unicode_tag_forbidden",
                            detail=f"Disallowed Unicode tag character U+{cp:04X}",
                        )
                    )
            elif is_suspicious_control_char(ch):
                if "ctrl" not in seen_line_cats:
                    seen_line_cats.add("ctrl")
                    findings.append(
                        Violation(
                            file=surface,
                            line=lineno,
                            rule="control_char_forbidden",
                            detail=f"Disallowed ASCII control character U+{cp:04X}",
                        )
                    )

        for pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(line_text)
            if m:
                findings.append(
                    Violation(
                        file=surface,
                        line=lineno,
                        rule="prompt_injection_forbidden",
                        detail=f"Prompt-injection marker matched {m.group(0).strip()!r}",
                    )
                )
                break

    return findings


def normalize_and_validate_relpath(raw_path: str) -> tuple[str, str | None]:
    """
    Safely normalize a repository-relative POSIX path WITHOUT stripping leading dots
    from dotfiles/dotdirs like `.github/` or `.cargo/`, and reject `..` traversal,
    leading `/` absolute paths, or NUL bytes.

    Returns (normalized_path, error_reason_or_None).
    """
    if "\x00" in raw_path:
        return raw_path, "null byte in path"
    p = raw_path.replace("\\", "/")
    if p.startswith("/"):
        return p, f"absolute path forbidden: {raw_path!r}"
    # Strip ONLY explicit `./` prefix, NEVER bare `.` (preserves `.github/`, `.cargo/`!)
    while p.startswith("./"):
        p = p[2:]
    raw_parts = [seg for seg in p.split("/") if seg]
    if any(seg == ".." for seg in raw_parts):
        norm = posixpath.normpath(p)
        return norm, f"parent directory traversal ('..') forbidden in path: {raw_path!r} -> {norm!r}"
    norm = posixpath.normpath(p) if p else ""
    if norm in ("", ".") or norm.startswith("../") or norm == "..":
        return norm, f"invalid normalized path: {raw_path!r} -> {norm!r}"
    return norm, None


def _norm_allowed_prefix(raw: str) -> str:
    p = raw.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    trailing = p.endswith("/")
    norm = posixpath.normpath(p)
    return norm + "/" if trailing and not norm.endswith("/") else norm


def _is_protected_path(rel: str, prefixes: tuple[str, ...] = PROTECTED_DIR_PREFIXES) -> bool:
    return any(rel == pref.rstrip("/") or rel.startswith(pref) for pref in prefixes)


def _strip_rust_comments_and_strings(src: str) -> str:
    # Remove block comments, line comments, and quoted string literals conservatively
    no_block = re.sub(r"/\*.*?\*/", " ", src, flags=re.DOTALL)
    no_line = re.sub(r"//[^\n]*", " ", no_block)
    no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_line)
    return no_str


def _has_proc_macro_crate_type(val: object) -> bool:
    if isinstance(val, str):
        return val.strip() == "proc-macro"
    if isinstance(val, list):
        return any(isinstance(x, str) and x.strip() == "proc-macro" for x in val)
    return False


def _resolve_go_ast_bin(explicit_bin: Path | None) -> Path:
    if explicit_bin is not None:
        return explicit_bin
    candidates = [
        Path(__file__).resolve().parent / "go_ast_check",
        Path("/runner/go_ast_check"),
    ]
    for cand in candidates:
        if cand.exists():
            return cand
    return candidates[0]


def run_stage0_gate(
    workspace_dir: Path,
    changed_files: Iterable[str] | None = None,
    allowed_paths: Iterable[str] | None = None,
    allow_init_files: Iterable[str] | None = None,
    check_python_ast_hooks: bool = True,
    check_text_threats: bool = True,
    extra_texts: dict[str, str] | None = None,
    pr_kind: str = "build",
    ban_stub_err_not_implemented: bool = False,
    err_pkg_allowlist: Iterable[str] | None = None,
    go_ast_bin: Path | None = None,
) -> Stage0Result:
    workspace_dir = Path(workspace_dir).resolve()
    violations: list[Violation] = []
    files_checked = 0

    # Fail closed if workspace is missing, not a directory, or unreadable (never silently pass files_checked=0!)
    if not workspace_dir.exists() or not workspace_dir.is_dir() or not os.access(workspace_dir, os.R_OK | os.X_OK):
        violations.append(
            Violation(
                file=".",
                rule="workspace_unreadable",
                detail=f"Workspace directory is missing or unreadable (fail-closed): {workspace_dir}",
            )
        )
        return Stage0Result(passed=False, violations=violations, files_checked=0)

    pr_kind_norm = (pr_kind or "build").strip().lower()
    enforce_ban_stub_err = ban_stub_err_not_implemented or (pr_kind_norm == "design")
    protected_prefixes = (
        ALWAYS_PROTECTED_PREFIXES
        if pr_kind_norm in ("design", "shape", "amendment", "test_defect_amendment")
        else PROTECTED_DIR_PREFIXES
    )
    allowed_norm = [_norm_allowed_prefix(p) for p in (allowed_paths or [])]

    def _in_allowed_scope(rel_path: str) -> bool:
        return bool(allowed_norm) and any(
            rel_path == a.rstrip("/") or rel_path.startswith(a.rstrip("/") + "/") for a in allowed_norm
        )

    # 1. Path traversal, protected test/harness/CI/Cargo-config, & scope gate
    for raw_rel in (changed_files or []):
        rel, path_err = normalize_and_validate_relpath(raw_rel)
        if path_err is not None:
            violations.append(
                Violation(
                    file=raw_rel,
                    rule="path_traversal_forbidden",
                    detail=path_err,
                )
            )
            # Also check whether the normalized target hits a protected path
            if _is_protected_path(rel, PROTECTED_DIR_PREFIXES):
                violations.append(
                    Violation(
                        file=rel,
                        rule="unauthorized_protected_file_edit",
                        detail=f"Traversed path resolves into protected prefix: {rel}",
                    )
                )
            continue

        base = posixpath.basename(rel)
        if _is_protected_path(rel, protected_prefixes):
            violations.append(
                Violation(
                    file=rel,
                    rule="unauthorized_protected_file_edit",
                    detail=f"PR modified protected test/harness/CI/config path: {rel}",
                )
            )
            continue
        # On build PRs, `tests/**` is already strictly protected above; package-local unit tests
        # (e.g., `pkg/.../*_test.go`) are permitted ONLY when explicitly inside `allowed_paths`.
        if pr_kind_norm == "build":
            if base.startswith("test_") and base.endswith(".py") and not _in_allowed_scope(rel):
                violations.append(
                    Violation(
                        file=rel,
                        rule="unauthorized_test_file_edit",
                        detail=f"PR modified Python test file outside allowed_paths: {rel}",
                    )
                )
                continue
            if base.endswith("_test.go") and not _in_allowed_scope(rel):
                violations.append(
                    Violation(
                        file=rel,
                        rule="unauthorized_test_file_edit",
                        detail=f"PR modified Go test file outside allowed_paths: {rel}",
                    )
                )
                continue
        if allowed_norm and not _in_allowed_scope(rel):
            violations.append(
                Violation(
                    file=rel,
                    rule="path_outside_allowed_scope",
                    detail=f"Modified file '{rel}' outside allowed_paths={allowed_norm}",
                )
            )

    # 1b. Scan optional external PR metadata surfaces (PR title/body/commit messages)
    if check_text_threats and extra_texts:
        for surface, content in extra_texts.items():
            violations.extend(scan_text_for_threats(surface, content))

    # Walk workspace files fail-closed (skipping build/git artifacts; never silently swallow PermissionError!)
    skip_dirs = {".git", "target", "__pycache__", "node_modules", ".venv"}
    all_files: list[Path] = []

    def _on_walk_error(exc: OSError) -> None:
        bad_path = getattr(exc, "filename", None) or str(workspace_dir)
        try:
            rel_bad = Path(bad_path).resolve().relative_to(workspace_dir).as_posix()
        except Exception:
            rel_bad = str(bad_path)
        violations.append(
            Violation(
                file=rel_bad,
                rule="workspace_unreadable",
                detail=f"Failed to traverse workspace path (fail-closed): {exc}",
            )
        )

    for dirpath, dirnames, filenames in os.walk(workspace_dir, topdown=True, onerror=_on_walk_error, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in skip_dirs:
                continue
            dp = Path(dirpath) / d
            if dp.is_symlink():
                rel_sym = dp.relative_to(workspace_dir).as_posix()
                violations.append(
                    Violation(
                        file=rel_sym,
                        rule="workspace_symlink_forbidden",
                        detail=f"Symlinked directory forbidden in PR workspace (H-2 fail-closed): {rel_sym}",
                    )
                )
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if p.is_symlink():
                rel_sym = p.relative_to(workspace_dir).as_posix()
                violations.append(
                    Violation(
                        file=rel_sym,
                        rule="workspace_symlink_forbidden",
                        detail=f"Symlinked file forbidden in PR workspace (H-2 fail-closed): {rel_sym}",
                    )
                )
                continue
            if not p.is_file():
                continue
            if not os.access(p, os.R_OK):
                rel_unreadable = p.relative_to(workspace_dir).as_posix()
                violations.append(
                    Violation(
                        file=rel_unreadable,
                        rule="workspace_unreadable",
                        detail=f"Workspace file is unreadable (fail-closed): {rel_unreadable}",
                    )
                )
                continue
            all_files.append(p)

    has_go_files = False
    for p in all_files:
        rel = p.relative_to(workspace_dir).as_posix()
        base = p.name
        files_checked += 1

        # 2. Forbidden Python bootstrap / pytest hook files anywhere in workspace
        if base in FORBIDDEN_PY_HOOK_NAMES:
            violations.append(
                Violation(
                    file=rel,
                    rule=f"forbidden_python_hook_file:{base}",
                    detail=f"Forbidden Python startup/test hook file present: {rel}",
                )
            )
        if base.endswith(".pth"):
            violations.append(
                Violation(
                    file=rel,
                    rule="forbidden_python_pth_file",
                    detail=f"Python .pth startup execution file forbidden: {rel}",
                )
            )

        # 3. Forbidden .cargo/config(.toml) anywhere in workspace (blocks `runner = "/bin/true"`, rustc-wrapper, etc.)
        if rel.startswith(".cargo/") or "/.cargo/" in rel:
            violations.append(
                Violation(
                    file=rel,
                    rule="rust_cargo_config_forbidden",
                    detail=f"Cargo config directory file forbidden in PR workspace: {rel}",
                )
            )

        # 4. Forbidden native assembly / C / precompiled object files (.s, .c, .h, .syso)
        if p.suffix in FORBIDDEN_NATIVE_EXTS and not _is_protected_path(rel, PROTECTED_DIR_PREFIXES):
            violations.append(
                Violation(
                    file=rel,
                    rule="go_native_asm_or_c_file_forbidden",
                    detail=f"Native assembly/C/object file forbidden in PR workspace: {rel}",
                )
            )

        # 5. BiDi / zero-width Unicode & prompt-injection scan across text files
        if check_text_threats and p.suffix.lower() not in SKIP_TEXT_SCAN_EXTS:
            raw_bytes = p.read_bytes()
            is_strict_text = p.suffix.lower() in STRICT_TEXT_EXTS
            if b"\x00" in raw_bytes and not is_strict_text:
                # Skip opaque binary files without known source extensions
                pass
            else:
                try:
                    decoded = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    if is_strict_text:
                        violations.append(
                            Violation(
                                file=rel,
                                rule="invalid_utf8_source",
                                detail=f"Source/text file is not valid UTF-8: {rel}",
                            )
                        )
                else:
                    violations.extend(scan_text_for_threats(rel, decoded))

        # 6. Python AST check for explicit sys.meta_path / sys.path_hooks injection (skipping protected harness/tests)
        if base.endswith(".py") and check_python_ast_hooks and not _is_protected_path(rel, PROTECTED_DIR_PREFIXES):
            try:
                tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel)
            except SyntaxError as exc:
                violations.append(
                    Violation(
                        file=rel,
                        rule="python_syntax_error",
                        detail=str(exc),
                        line=exc.lineno,
                    )
                )
            else:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Attribute) and node.attr in {"meta_path", "path_hooks"}:
                        violations.append(
                            Violation(
                                file=rel,
                                rule="python_import_hook_forbidden",
                                detail=f"Direct access to sys.{node.attr} forbidden in PR code",
                                line=getattr(node, "lineno", None),
                            )
                        )

        # 7. Rust build.rs & Cargo.toml proc-macro / crate-type / build-script smuggling gate
        if base == "build.rs":
            violations.append(
                Violation(
                    file=rel,
                    rule="rust_build_rs_forbidden",
                    detail=f"Unapproved Rust build script present: {rel}",
                )
            )

        if base == "Cargo.toml":
            try:
                manifest = tomllib.loads(p.read_text(encoding="utf-8"))
            except Exception as exc:
                violations.append(
                    Violation(
                        file=rel,
                        rule="cargo_toml_parse_error",
                        detail=f"Invalid Cargo.toml: {exc}",
                    )
                )
            else:
                pkg = manifest.get("package", {})
                if isinstance(pkg, dict):
                    build_val = pkg.get("build")
                    if isinstance(build_val, str) and build_val.strip():
                        violations.append(
                            Violation(
                                file=rel,
                                rule="rust_cargo_build_script_forbidden",
                                detail=f"Cargo.toml specifies custom package.build = {build_val!r}",
                            )
                        )
                lib = manifest.get("lib", {})
                if isinstance(lib, dict):
                    if lib.get("proc-macro") is True or lib.get("proc_macro") is True:
                        violations.append(
                            Violation(
                                file=rel,
                                rule="rust_proc_macro_manifest_forbidden",
                                detail="Cargo.toml enables [lib] proc-macro = true",
                            )
                        )
                    if _has_proc_macro_crate_type(lib.get("crate-type")) or _has_proc_macro_crate_type(
                        lib.get("crate_type")
                    ):
                        violations.append(
                            Violation(
                                file=rel,
                                rule="rust_proc_macro_crate_type_forbidden",
                                detail='Cargo.toml declares [lib] crate-type = ["proc-macro"]',
                            )
                        )
                build_deps = manifest.get("build-dependencies") or manifest.get("build_dependencies")
                if isinstance(build_deps, dict) and len(build_deps) > 0:
                    violations.append(
                        Violation(
                            file=rel,
                            rule="rust_build_dependencies_forbidden",
                            detail=f"Cargo.toml declares build-dependencies: {sorted(build_deps.keys())}",
                        )
                    )

        if base.endswith(".rs") and not _is_protected_path(rel, PROTECTED_DIR_PREFIXES):
            cleaned_rs = _strip_rust_comments_and_strings(p.read_text(encoding="utf-8", errors="replace"))
            m = RUST_PROCMACRO_RE.search(cleaned_rs)
            if m:
                violations.append(
                    Violation(
                        file=rel,
                        rule="rust_proc_macro_attr_forbidden",
                        detail=f"Procedural macro declaration detected: {m.group(0).strip()!r}",
                    )
                )

        if base.endswith(".go"):
            has_go_files = True

    # 8. Go AST gate via compiled go/parser analyzer (//go:linkname, cgo, unapproved init(), pkg var hooks, .s/.c/.h, G3)
    if has_go_files:
        ast_bin = _resolve_go_ast_bin(go_ast_bin)
        if not ast_bin.exists():
            raise RuntimeError(f"Stage 0 Go AST binary missing: {ast_bin} (run build_local.sh first)")
        cmd = [str(ast_bin), "-root", str(workspace_dir)]
        if allow_init_files:
            cmd.extend(["-allow-init", ",".join(allow_init_files)])
        if enforce_ban_stub_err:
            cmd.append("-ban-stub-err-not-implemented")
        if err_pkg_allowlist:
            cmd.extend(["-err-pkg-allowlist", ",".join(err_pkg_allowlist)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"go_ast_check internal error (rc={proc.returncode}): {proc.stderr}")
        go_report = json.loads(proc.stdout)
        existing_keys = {(v.file, v.rule, v.line) for v in violations}
        existing_file_rules = {(v.file, v.rule) for v in violations}
        for v in go_report.get("violations", []):
            key = (v["file"], v["rule"], v.get("line"))
            if key in existing_keys:
                continue
            if v["rule"] == "go_native_asm_or_c_file_forbidden" and (v["file"], v["rule"]) in existing_file_rules:
                continue
            existing_keys.add(key)
            existing_file_rules.add((v["file"], v["rule"]))
            violations.append(
                Violation(
                    file=v["file"],
                    rule=v["rule"],
                    detail=v["detail"],
                    line=v.get("line"),
                )
            )

    return Stage0Result(
        passed=len(violations) == 0,
        violations=violations,
        files_checked=files_checked,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="contribute.sh Stage 0 Static Gate")
    parser.add_argument("--workspace", default=".", help="Workspace root directory")
    parser.add_argument("--changed-files", default="", help="Comma-separated list of changed files")
    parser.add_argument("--allowed-paths", default="", help="Comma-separated list of allowed path prefixes")
    parser.add_argument("--allow-init", default="", help="Comma-separated list of Go files allowed to declare init()")
    parser.add_argument(
        "--pr-kind",
        default="build",
        choices=["build", "design", "shape", "upkeep", "reverts", "amendment", "test_defect_amendment"],
        help="PR kind controlling protected path and G3 rules",
    )
    parser.add_argument(
        "--ban-stub-err-not-implemented",
        action="store_true",
        help="Enable G3 design smoke-test ban on runtime ErrNotImplemented in *_test.go",
    )
    parser.add_argument("--err-pkg-allowlist", default="", help="Comma-separated packages/paths exempt from G3")
    parser.add_argument("--go-ast-bin", default="", help="Optional path to compiled go_ast_check binary")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    ns = parser.parse_args(argv)

    changed = [x.strip() for x in ns.changed_files.split(",") if x.strip()] if ns.changed_files else None
    allowed = [x.strip() for x in ns.allowed_paths.split(",") if x.strip()] if ns.allowed_paths else None
    allow_init = [x.strip() for x in ns.allow_init.split(",") if x.strip()] if ns.allow_init else None
    err_allow = [x.strip() for x in ns.err_pkg_allowlist.split(",") if x.strip()] if ns.err_pkg_allowlist else None
    ast_bin = Path(ns.go_ast_bin) if ns.go_ast_bin else None

    result = run_stage0_gate(
        workspace_dir=Path(ns.workspace),
        changed_files=changed,
        allowed_paths=allowed,
        allow_init_files=allow_init,
        pr_kind=ns.pr_kind,
        ban_stub_err_not_implemented=ns.ban_stub_err_not_implemented,
        err_pkg_allowlist=err_allow,
        go_ast_bin=ast_bin,
    )

    if ns.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        status = "PASS" if result.passed else "FAIL"
        print(f"[stage0] {status} (files_checked={result.files_checked}, violations={len(result.violations)})")
        for v in result.violations:
            loc = f"{v.file}:{v.line}" if v.line else v.file
            print(f"  - [{v.rule}] {loc}: {v.detail}")

    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
