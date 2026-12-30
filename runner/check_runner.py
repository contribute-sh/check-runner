#!/usr/bin/env python3
"""
Hardened Phase 1A Rootless `--network=none` Check-Runner (`contribute-sh/check-runner`).

Architecture:
1. Stage 0 Static Gate runs strictly OUTSIDE any container before code execution/compilation
   (dotfile-preserving normalization, protected paths, Python/Rust/Go hook blockers,
   G3 `ErrNotImplemented` design smoke-test ban, BiDi/zero-width/prompt-injection scan).
2. Enforces immutable `@sha256` image digest pinning (strictly rejects floating tags!).
3. Executes untrusted PR code inside ephemeral Docker containers with mandatory flags:
     --init --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
     --pids-limit=256 --memory=512m --memory-swap=512m --cpus=1
     --tmpfs /tmp:rw,noexec,nosuid,size=128m --tmpfs /scratch:rw,noexec,nosuid,size=64m
     --user 10001:10001
4. Stage-1 offline build → Stage-3 host-driven per-case `:ro` black-box execution across
   Python, Go, AND Rust:
   - Stage 1 compiles ONLY the protected worker binary offline using a dedicated ephemeral
     `--tmpfs /build:rw,exec,nosuid,nodev,size=256m` (keeping `/tmp` strictly `noexec`!),
     `RUSTFLAGS="-C linker-features=-lld"`, and exports ONLY a single flat `0555` binary.
   - Stage 3 mounts ONLY that compiled binary `:ro` per test case with `ppid == 1`
     (`docker-init`, eliminating `/proc/<ppid>/fd/3` crosstalk without `CAP_SETUID`).
   - Only a single case's raw `args` JSON enters each container (zero future cases, zero
     nonces, zero expected values, zero verdict logic).
5. Mounts `main`-warmed cache strictly `:ro` and verifies before/after SHA-256 tree hash.
6. Trusted host-side `IsolatedVerdictPipe` (`O_CLOEXEC`, `close_fds=True`) ignores raw PR
   stdout/stderr and forged TAP/JUnit XML, suppresses stdout secret canaries, and classifies
   premature `os._exit(0)` / `os.Exit(0)` / `syscall.Exit(0)` / `std::process::exit(0)` as
   `crash`.
7. Provides `run_preflight_suite` for `/runner/check-all.sh` with G8 failure-first structured
   log extraction.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .format_failures import format_test_output
from .stage0_gate import Stage0Result, run_stage0_gate


# Accepts:
#   - sha256:<64-hex>
#   - <repo>@sha256:<64-hex>
#   - <repo>:<tag>@sha256:<64-hex>
# Rejects floating tags without @sha256:<64-hex>.
SHA256_REF_RE = re.compile(
    r"^(?:[a-zA-Z0-9._/-]+(?::[a-zA-Z0-9._-]+)?@)?sha256:[0-9a-f]{64}$"
)


@dataclass
class CaseSpec:
    case_id: str
    args: Any
    expected: Any


@dataclass
class CaseVerdict:
    case_id: str
    status: str  # "pass" | "spec_mismatch" | "crash" | "timeout" | "resource_limit" | "exception"
    passed: bool
    failure_class: str | None = None  # None | "spec_mismatch" | "crash" | "timeout" | "resource_limit"


@dataclass
class RunnerVerdict:
    passed: bool
    stage: str  # "stage0" | "build" | "exec" | "digest_check" | "preflight"
    failure_class: str | None
    image_digest: str
    stage0: dict | None = None
    cases: list[dict] = field(default_factory=list)
    cache_sha256_before: str | None = None
    cache_sha256_after: str | None = None
    cache_intact: bool | None = None
    container_exit_code: int | None = None
    oom_killed: bool = False
    timed_out: bool = False
    duration_ms: float = 0.0
    formatted_summary: str = ""
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def hash_directory_tree(root: Path) -> str:
    """Compute a deterministic SHA-256 digest over all relative paths and file contents."""
    root = Path(root).resolve()
    h = hashlib.sha256()
    if not root.exists():
        return h.hexdigest()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_dir():
            h.update(f"D:{rel}\n".encode("utf-8"))
        elif p.is_symlink():
            h.update(f"L:{rel}->{os.readlink(p)}\n".encode("utf-8"))
        elif p.is_file():
            data = p.read_bytes()
            h.update(f"F:{rel}:{len(data)}:".encode("utf-8"))
            h.update(hashlib.sha256(data).digest())
            h.update(b"\n")
    return h.hexdigest()


class IsolatedVerdictPipe:
    """
    Dedicated control pipe held strictly inside the trusted out-of-process host harness.
    Both FDs are non-inheritable (`O_CLOEXEC`), and child container processes run with
    `close_fds=True` in a separate mount/PID/user namespace, making the pipe structurally
    unwritable by untrusted PR code.
    """

    def __init__(self) -> None:
        self._r_fd, self._w_fd = os.pipe()
        os.set_inheritable(self._r_fd, False)
        os.set_inheritable(self._w_fd, False)
        self._writer = os.fdopen(self._w_fd, "w", encoding="utf-8", buffering=1)
        self._closed_writer = False

    def write_case(self, verdict: CaseVerdict) -> None:
        self._writer.write(json.dumps(asdict(verdict)) + "\n")
        self._writer.flush()

    def finalize_and_read(self) -> list[dict]:
        if not self._closed_writer:
            self._writer.close()
            self._closed_writer = True
        chunks: list[bytes] = []
        while True:
            b = os.read(self._r_fd, 65536)
            if not b:
                break
            chunks.append(b)
        os.close(self._r_fd)
        text = b"".join(chunks).decode("utf-8").strip()
        if not text:
            return []
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def verify_pinned_image(pinned_ref: str) -> str:
    """
    Enforce immutable sha256 image digest pinning.
    Strictly refuses floating tags (e.g. `:latest`, `:phase1a`, `:v1`) and verifies the
    local Docker image ID or RepoDigest matches the requested sha256 hash exactly.
    """
    if not SHA256_REF_RE.match(pinned_ref):
        raise ValueError(
            f"Unpinned image reference rejected: {pinned_ref!r} "
            "(must be `sha256:<64-hex>`, `<repo>@sha256:<64-hex>`, or `<repo>:<tag>@sha256:<64-hex>`)"
        )
    proc = subprocess.run(
        ["docker", "image", "inspect", pinned_ref, "--format", "{{.Id}} {{json .RepoDigests}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Pinned image not found in local Docker store: {pinned_ref!r} ({proc.stderr.strip()})"
        )
    parts = proc.stdout.strip().split(" ", 1)
    resolved_id = parts[0]
    repo_digests = json.loads(parts[1]) if len(parts) > 1 and parts[1].strip() else []
    expected_digest = pinned_ref.split("@", 1)[-1]
    digest_matches = (resolved_id == expected_digest) or any(
        d.endswith("@" + expected_digest) for d in repo_digests
    )
    if not digest_matches:
        raise RuntimeError(
            f"Digest mismatch: requested {expected_digest}, got id={resolved_id}, repo_digests={repo_digests}"
        )
    return resolved_id


def _inspect_container_state(container_name: str) -> tuple[int | None, bool]:
    proc = subprocess.run(
        [
            "docker",
            "inspect",
            container_name,
            "--format",
            "{{.State.ExitCode}} {{.State.OOMKilled}}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None, False
    parts = proc.stdout.strip().split()
    if len(parts) != 2:
        return None, False
    return int(parts[0]), parts[1].lower() == "true"


def _rm_container(container_name: str) -> None:
    subprocess.run(
        ["docker", "rm", "-f", container_name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def _kill_container(container_name: str) -> None:
    subprocess.run(
        ["docker", "kill", container_name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


class HardenedCheckRunner:
    """Hardened Phase 1A rootless `--network=none` container check-runner."""

    def __init__(
        self,
        pinned_image_ref: str,
        memory_limit: str = "512m",
        pids_limit: int = 256,
        cpus: str = "1",
        tmpfs_size: str = "128m",
        user: str = "10001:10001",
    ) -> None:
        self.pinned_image_ref = pinned_image_ref
        self.resolved_digest = verify_pinned_image(pinned_image_ref)
        self.memory_limit = memory_limit
        self.pids_limit = pids_limit
        self.cpus = cpus
        self.tmpfs_size = tmpfs_size
        self.user = user

    def _docker_base_cmd(
        self,
        container_name: str,
        workspace_dir: Path | None = None,
        cache_dir: Path | None = None,
        extra_mounts: list[str] | None = None,
        extra_tmpfs: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        interactive: bool = False,
        remove_on_exit: bool = False,
        mount_exec_build_tmpfs: bool = False,
        build_tmpfs_size: str = "256m",
    ) -> list[str]:
        cmd = ["docker", "run", "--name", container_name]
        if remove_on_exit:
            cmd.append("--rm")
        if interactive:
            cmd.append("-i")
        cmd.extend([
            "--init",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={self.pids_limit}",
            f"--memory={self.memory_limit}",
            f"--memory-swap={self.memory_limit}",
            f"--cpus={self.cpus}",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,size={self.tmpfs_size}",
            "--tmpfs",
            "/scratch:rw,noexec,nosuid,size=64m",
            "--user",
            self.user,
            "-e",
            "PYTHONSAFEPATH=1",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "HOME=/scratch",
            "-e",
            "TMPDIR=/tmp",
            "-e",
            "GOCACHE=/scratch/gocache",
            "-e",
            "GOPATH=/scratch/gopath",
            "-e",
            "GOPROXY=off",
            "-e",
            "GOSUMDB=off",
            "-e",
            "CGO_ENABLED=0",
            "-e",
            "RUSTFLAGS=-C linker-features=-lld",
        ])
        if mount_exec_build_tmpfs:
            cmd.extend(["--tmpfs", f"/build:rw,exec,nosuid,nodev,size={build_tmpfs_size}"])
        for tf in extra_tmpfs or []:
            cmd.extend(["--tmpfs", tf])
        if workspace_dir is not None:
            cmd.extend(["-v", f"{Path(workspace_dir).resolve()}:/workspace:ro"])
        if cache_dir is not None:
            cmd.extend(["-v", f"{Path(cache_dir).resolve()}:/cache:ro"])
        for m in extra_mounts or []:
            cmd.extend(["-v", m])
        for k, v in (extra_env or {}).items():
            cmd.extend(["-e", f"{k}={v}"])
        cmd.append(self.pinned_image_ref)
        return cmd

    def _run_single_case_container(
        self,
        prefix: str,
        shell_cmd: str,
        case: CaseSpec,
        workspace_dir: Path | None = None,
        cache_dir: Path | None = None,
        extra_mounts: list[str] | None = None,
        timeout_sec: float = 5.0,
    ) -> tuple[CaseVerdict, int | None, bool, bool]:
        """
        Execute ONE test case inside its own fresh ephemeral container (`ppid == 1`).
        Sends ONLY raw `case.args` JSON on stdin (zero future cases, zero nonces, zero expected).
        Requires exactly ONE valid JSON object line `{"ok": true, "value": ...}` and exit code 0;
        empty output (premature exit(0)), forged TAP/JUnit noise, or non-zero exit -> `crash`.
        """
        cname = f"{prefix}-{uuid.uuid4().hex[:10]}"
        cmd = self._docker_base_cmd(
            container_name=cname,
            workspace_dir=workspace_dir,
            cache_dir=cache_dir,
            extra_mounts=extra_mounts,
            interactive=True,
        )
        cmd.extend(["-c", shell_cmd])

        stdin_blob = (json.dumps(case.args) + "\n").encode("utf-8")
        timed_out = False
        stdout_bytes = b""
        rc: int | None = None
        oom_killed = False

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,  # Suppress untrusted PR stderr completely
                close_fds=True,
            )
            try:
                stdout_bytes, _ = proc.communicate(input=stdin_blob, timeout=timeout_sec)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_container(cname)
                try:
                    stdout_bytes, _ = proc.communicate(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                rc = proc.returncode

            insp_rc, oom_killed = _inspect_container_state(cname)
            if insp_rc is not None:
                rc = insp_rc
        finally:
            _rm_container(cname)

        if oom_killed:
            return CaseVerdict(case.case_id, "resource_limit", False, "resource_limit"), rc, True, timed_out
        if timed_out:
            return CaseVerdict(case.case_id, "timeout", False, "timeout"), rc, False, True

        lines = [ln.strip() for ln in stdout_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if rc != 0 or len(lines) != 1:
            return CaseVerdict(case.case_id, "crash", False, "crash"), rc, False, False

        try:
            obj = json.loads(lines[0])
        except json.JSONDecodeError:
            return CaseVerdict(case.case_id, "crash", False, "crash"), rc, False, False

        if not isinstance(obj, dict) or "ok" not in obj:
            return CaseVerdict(case.case_id, "crash", False, "crash"), rc, False, False

        if obj.get("ok") is True and "value" in obj:
            if obj["value"] == case.expected:
                return CaseVerdict(case.case_id, "pass", True, None), rc, False, False
            return CaseVerdict(case.case_id, "spec_mismatch", False, "spec_mismatch"), rc, False, False

        return CaseVerdict(case.case_id, "exception", False, "crash"), rc, False, False

    def _run_case_suite(
        self,
        prefix: str,
        shell_cmd: str,
        cases: list[CaseSpec],
        t0: float,
        stage0_dict: dict | None,
        workspace_dir: Path | None = None,
        cache_dir: Path | None = None,
        cache_before: str | None = None,
        extra_mounts: list[str] | None = None,
        per_case_timeout: float = 5.0,
    ) -> RunnerVerdict:
        verdict_pipe = IsolatedVerdictPipe()
        all_passed = True
        top_failure: str | None = None
        last_rc: int | None = None
        any_oom = False
        any_timeout = False

        for c in cases:
            cv, rc, oom, to = self._run_single_case_container(
                prefix=prefix,
                shell_cmd=shell_cmd,
                case=c,
                workspace_dir=workspace_dir,
                cache_dir=cache_dir,
                extra_mounts=extra_mounts,
                timeout_sec=per_case_timeout,
            )
            last_rc = rc
            any_oom = any_oom or oom
            any_timeout = any_timeout or to
            if not cv.passed:
                all_passed = False
                if top_failure is None:
                    top_failure = cv.failure_class
            verdict_pipe.write_case(cv)

        recorded_cases = verdict_pipe.finalize_and_read()
        cache_after = hash_directory_tree(cache_dir) if cache_dir else None
        cache_intact = (cache_before == cache_after) if cache_dir else None
        if cache_intact is False:
            all_passed = False
            top_failure = "cache_tampered"

        return RunnerVerdict(
            passed=all_passed and not any_timeout and not any_oom,
            stage="exec",
            failure_class=top_failure,
            image_digest=self.resolved_digest,
            stage0=stage0_dict,
            cases=recorded_cases,
            cache_sha256_before=cache_before,
            cache_sha256_after=cache_after,
            cache_intact=cache_intact,
            container_exit_code=last_rc,
            oom_killed=any_oom,
            timed_out=any_timeout,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def run_python_check(
        self,
        workspace_dir: Path,
        module_relpath: str,
        func_name: str,
        cases: list[CaseSpec],
        changed_files: Iterable[str] | None = None,
        allowed_paths: Iterable[str] | None = None,
        cache_dir: Path | None = None,
        per_case_timeout: float = 5.0,
        run_stage0: bool = True,
        check_python_ast_hooks: bool = True,
        pr_kind: str = "build",
    ) -> RunnerVerdict:
        t0 = time.perf_counter()
        cache_before = hash_directory_tree(cache_dir) if cache_dir else None

        stage0_dict = None
        if run_stage0:
            s0: Stage0Result = run_stage0_gate(
                workspace_dir=workspace_dir,
                changed_files=changed_files,
                allowed_paths=allowed_paths,
                check_python_ast_hooks=check_python_ast_hooks,
                pr_kind=pr_kind,
            )
            stage0_dict = s0.to_dict()
            if not s0.passed:
                cache_after = hash_directory_tree(cache_dir) if cache_dir else None
                return RunnerVerdict(
                    passed=False,
                    stage="stage0",
                    failure_class="stage0_rejected",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    cache_sha256_before=cache_before,
                    cache_sha256_after=cache_after,
                    cache_intact=(cache_before == cache_after) if cache_dir else None,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    notes="Blocked by Stage 0 static gate prior to container execution.",
                )

        shell_cmd = (
            "exec /usr/bin/python3.12 -I -S /runner/in_container_worker.py "
            f"--module-path /workspace/{module_relpath.lstrip('/')} "
            f"--func {func_name}"
        )
        return self._run_case_suite(
            prefix="cr-py",
            shell_cmd=shell_cmd,
            cases=cases,
            t0=t0,
            stage0_dict=stage0_dict,
            workspace_dir=workspace_dir,
            cache_dir=cache_dir,
            cache_before=cache_before,
            per_case_timeout=per_case_timeout,
        )

    def run_go_check(
        self,
        workspace_dir: Path,
        worker_pkg: str,
        cases: list[CaseSpec],
        changed_files: Iterable[str] | None = None,
        allowed_paths: Iterable[str] | None = None,
        allow_init_files: Iterable[str] | None = None,
        cache_dir: Path | None = None,
        build_timeout_sec: float = 45.0,
        per_case_timeout: float = 5.0,
        run_stage0: bool = True,
        pr_kind: str = "build",
        ban_stub_err_not_implemented: bool = False,
    ) -> RunnerVerdict:
        """
        Two-stage Go verification:
        - Stage 0: Static Go AST (`go/parser`) check blocking `//go:linkname`, cgo, `.s`/`.c`/`.h`,
          package-level var IIFE/exit hooks, unapproved `init()`, and G3 `ErrNotImplemented`.
        - Stage 1 (Build container): Offline `go build` using dedicated ephemeral
          `/build:rw,exec,nosuid,nodev` (keeping `/tmp` strictly `noexec`), exporting ONLY a
          single flat `chmod 0555` binary `/export/pr_worker`.
        - Stage 3 (Per-case black-box exec containers): Mounts compiled `/build/pr_worker` `:ro`,
          sends single-case raw args on stdin (`ppid=1`), captures exact output, classifies
          premature `os.Exit(0)` / `syscall.Exit(0)` as `crash`.
        """
        t0 = time.perf_counter()
        cache_before = hash_directory_tree(cache_dir) if cache_dir else None

        stage0_dict = None
        if run_stage0:
            s0 = run_stage0_gate(
                workspace_dir=workspace_dir,
                changed_files=changed_files,
                allowed_paths=allowed_paths,
                allow_init_files=allow_init_files,
                pr_kind=pr_kind,
                ban_stub_err_not_implemented=ban_stub_err_not_implemented,
            )
            stage0_dict = s0.to_dict()
            if not s0.passed:
                cache_after = hash_directory_tree(cache_dir) if cache_dir else None
                return RunnerVerdict(
                    passed=False,
                    stage="stage0",
                    failure_class="stage0_rejected",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    cache_sha256_before=cache_before,
                    cache_sha256_after=cache_after,
                    cache_intact=(cache_before == cache_after) if cache_dir else None,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    notes="Blocked by Stage 0 Go AST gate prior to compilation.",
                )

        export_dir = Path(tempfile.mkdtemp(prefix="cr_gobuild_"))
        os.chmod(export_dir, 0o777)
        build_cname = f"cr-gobuild-{uuid.uuid4().hex[:10]}"

        try:
            build_cmd = self._docker_base_cmd(
                container_name=build_cname,
                workspace_dir=workspace_dir,
                cache_dir=cache_dir,
                mount_exec_build_tmpfs=True,
                build_tmpfs_size="256m",
                extra_mounts=[f"{export_dir}:/export:rw"],
                extra_env={
                    "GOCACHE": "/build/gocache",
                    "GOPATH": "/build/gopath",
                    "GOTMPDIR": "/build/gotmp",
                },
            )
            build_cmd.extend([
                "-c",
                (
                    "mkdir -p /build/gocache /build/gopath /build/gotmp && "
                    f"cd /workspace && /usr/local/go/bin/go build -trimpath -o /build/pr_worker {worker_pkg} && "
                    "cat /build/pr_worker > /export/pr_worker && chmod 0555 /export/pr_worker"
                ),
            ])
            try:
                bproc = subprocess.run(
                    build_cmd,
                    capture_output=True,
                    text=True,
                    timeout=build_timeout_sec,
                    close_fds=True,
                )
            except subprocess.TimeoutExpired:
                _kill_container(build_cname)
                return RunnerVerdict(
                    passed=False,
                    stage="build",
                    failure_class="timeout",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    timed_out=True,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                )
            finally:
                _rm_container(build_cname)

            bin_path = export_dir / "pr_worker"
            if bproc.returncode != 0 or not bin_path.exists():
                return RunnerVerdict(
                    passed=False,
                    stage="build",
                    failure_class="build_failed",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    container_exit_code=bproc.returncode,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    notes=f"go build failed (rc={bproc.returncode}): {(bproc.stderr or bproc.stdout).strip()[:240]}",
                )

            return self._run_case_suite(
                prefix="cr-goexec",
                shell_cmd="exec /build/pr_worker",
                cases=cases,
                t0=t0,
                stage0_dict=stage0_dict,
                cache_dir=cache_dir,
                cache_before=cache_before,
                extra_mounts=[f"{bin_path}:/build/pr_worker:ro"],
                per_case_timeout=per_case_timeout,
            )
        finally:
            shutil.rmtree(export_dir, ignore_errors=True)

    def run_rust_check(
        self,
        workspace_dir: Path,
        worker_bin: str,
        cases: list[CaseSpec],
        changed_files: Iterable[str] | None = None,
        allowed_paths: Iterable[str] | None = None,
        cache_dir: Path | None = None,
        build_timeout_sec: float = 45.0,
        per_case_timeout: float = 5.0,
        run_stage0: bool = True,
        pr_kind: str = "build",
    ) -> RunnerVerdict:
        """
        Two-stage Rust verification:
        - Stage 0: Static manifest/AST gate blocking `build.rs`, `Cargo.toml` `[package].build` /
          `proc-macro` / `crate-type = ["proc-macro"]` / `build-dependencies`, `.cargo/config(.toml)`,
          and `#[proc_macro*]` anywhere in Rust source.
        - Stage 1 (Build container): Offline `cargo build --offline --locked --bin <worker_bin>`
          compiling into dedicated ephemeral `/build:rw,exec,nosuid,nodev` (keeping `/tmp` strictly
          `noexec`!) with `RUSTFLAGS="-C linker-features=-lld"`, exporting ONLY the compiled
          flat `0555` binary `/export/pr_worker` — NEVER invoking `cargo test` or Cargo `runner`!
        - Stage 3 (Per-case black-box exec containers): Mounts `/build/pr_worker` `:ro`, feeds
          single-case raw args on stdin (`ppid=1`), captures exact output over trusted host pipe,
          classifies premature `std::process::exit(0)` as `crash`.
        """
        t0 = time.perf_counter()
        cache_before = hash_directory_tree(cache_dir) if cache_dir else None

        stage0_dict = None
        if run_stage0:
            s0 = run_stage0_gate(
                workspace_dir=workspace_dir,
                changed_files=changed_files,
                allowed_paths=allowed_paths,
                pr_kind=pr_kind,
            )
            stage0_dict = s0.to_dict()
            if not s0.passed:
                cache_after = hash_directory_tree(cache_dir) if cache_dir else None
                return RunnerVerdict(
                    passed=False,
                    stage="stage0",
                    failure_class="stage0_rejected",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    cache_sha256_before=cache_before,
                    cache_sha256_after=cache_after,
                    cache_intact=(cache_before == cache_after) if cache_dir else None,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    notes="Blocked by Stage 0 Rust manifest/AST gate before cargo invocation.",
                )

        export_dir = Path(tempfile.mkdtemp(prefix="cr_rustbin_"))
        os.chmod(export_dir, 0o777)
        build_cname = f"cr-rsbuild-{uuid.uuid4().hex[:10]}"

        try:
            build_cmd = self._docker_base_cmd(
                container_name=build_cname,
                workspace_dir=workspace_dir,
                cache_dir=cache_dir,
                mount_exec_build_tmpfs=True,
                build_tmpfs_size="256m",
                extra_mounts=[f"{export_dir}:/export:rw"],
                extra_env={
                    "CARGO_TARGET_DIR": "/build/target",
                    "CARGO_HOME": "/build/cargo",
                    "RUSTFLAGS": "-C linker-features=-lld",
                },
            )
            build_cmd.extend([
                "-c",
                (
                    "mkdir -p /build/target /build/cargo && "
                    f"cd /workspace && cargo build --offline --locked --bin {worker_bin} && "
                    f"cat /build/target/debug/{worker_bin} > /export/pr_worker && "
                    "chmod 0555 /export/pr_worker"
                ),
            ])
            try:
                bproc = subprocess.run(
                    build_cmd,
                    capture_output=True,
                    text=True,
                    timeout=build_timeout_sec,
                    close_fds=True,
                )
            except subprocess.TimeoutExpired:
                _kill_container(build_cname)
                return RunnerVerdict(
                    passed=False,
                    stage="build",
                    failure_class="timeout",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    timed_out=True,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                )
            finally:
                _rm_container(build_cname)

            bin_path = export_dir / "pr_worker"
            if bproc.returncode != 0 or not bin_path.exists():
                return RunnerVerdict(
                    passed=False,
                    stage="build",
                    failure_class="build_failed",
                    image_digest=self.resolved_digest,
                    stage0=stage0_dict,
                    container_exit_code=bproc.returncode,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    notes=f"cargo build failed (rc={bproc.returncode}): {bproc.stderr.strip()[:240]}",
                )

            return self._run_case_suite(
                prefix="cr-rsexec",
                shell_cmd="exec /build/pr_worker",
                cases=cases,
                t0=t0,
                stage0_dict=stage0_dict,
                cache_dir=cache_dir,
                cache_before=cache_before,
                extra_mounts=[f"{bin_path}:/build/pr_worker:ro"],
                per_case_timeout=per_case_timeout,
            )
        finally:
            shutil.rmtree(export_dir, ignore_errors=True)

    def run_preflight_suite(
        self,
        workspace_dir: Path,
        lang: str = "auto",
        mode: str = "all",
        pr_kind: str = "build",
        ban_stub_err_not_implemented: bool = False,
        cache_dir: Path | None = None,
        timeout_sec: float = 60.0,
    ) -> RunnerVerdict:
        """
        Execute `/runner/check-all.sh` inside the hardened container with dedicated ephemeral
        `/build:rw,exec,nosuid,nodev` (while keeping `/tmp:rw,noexec,nosuid` and `/workspace:ro`),
        returning G8 failure-first formatted output.
        """
        t0 = time.perf_counter()
        cache_before = hash_directory_tree(cache_dir) if cache_dir else None
        cname = f"cr-preflight-{uuid.uuid4().hex[:10]}"

        cmd = self._docker_base_cmd(
            container_name=cname,
            workspace_dir=workspace_dir,
            cache_dir=cache_dir,
            mount_exec_build_tmpfs=True,
            build_tmpfs_size="256m",
        )
        args = ["/runner/check-all.sh", "--lang", lang, "--mode", mode, "--pr-kind", pr_kind]
        if ban_stub_err_not_implemented:
            args.append("--ban-stub-err-not-implemented")
        cmd.extend(args)

        timed_out = False
        stdout_text = ""
        stderr_text = ""
        rc: int | None = None
        oom_killed = False

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
            )
            try:
                out_b, err_b = proc.communicate(timeout=timeout_sec)
                rc = proc.returncode
                stdout_text = (out_b or b"").decode("utf-8", errors="replace")
                stderr_text = (err_b or b"").decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_container(cname)
                try:
                    proc.communicate(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                rc = proc.returncode

            insp_rc, oom_killed = _inspect_container_state(cname)
            if insp_rc is not None:
                rc = insp_rc
        finally:
            _rm_container(cname)

        cache_after = hash_directory_tree(cache_dir) if cache_dir else None
        cache_intact = (cache_before == cache_after) if cache_dir else None
        passed = (rc == 0) and (not timed_out) and (not oom_killed) and (cache_intact is not False)
        failure_class = None
        if oom_killed:
            failure_class = "resource_limit"
        elif timed_out:
            failure_class = "timeout"
        elif cache_intact is False:
            failure_class = "cache_tampered"
        elif rc != 0:
            failure_class = "check_failed"

        combined = stdout_text.strip()
        if not combined and stderr_text.strip():
            combined = format_test_output(stderr_text, fmt="auto").summary_text

        return RunnerVerdict(
            passed=passed,
            stage="preflight",
            failure_class=failure_class,
            image_digest=self.resolved_digest,
            cache_sha256_before=cache_before,
            cache_sha256_after=cache_after,
            cache_intact=cache_intact,
            container_exit_code=rc,
            oom_killed=oom_killed,
            timed_out=timed_out,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            formatted_summary=combined,
            notes=stderr_text.strip()[:400] if not passed and stderr_text.strip() else "",
        )

    def run_raw_container_probe(
        self,
        shell_cmd: str,
        workspace_dir: Path | None = None,
        cache_dir: Path | None = None,
        timeout_sec: float = 5.0,
        capture_probe_stdout: bool = False,
        mount_exec_build_tmpfs: bool = False,
    ) -> dict:
        """
        Executes a diagnostic probe directly inside the hardened container with ALL mandatory
        Phase 1A flags enforced. Public verdict records NEVER include raw PR stdout.
        """
        t0 = time.perf_counter()
        cache_before = hash_directory_tree(cache_dir) if cache_dir else None
        cname = f"cr-probe-{uuid.uuid4().hex[:10]}"
        cmd = self._docker_base_cmd(
            container_name=cname,
            workspace_dir=workspace_dir,
            cache_dir=cache_dir,
            mount_exec_build_tmpfs=mount_exec_build_tmpfs,
        )
        cmd.extend(["-c", shell_cmd])

        timed_out = False
        stdout_text = ""
        stderr_text = ""
        rc: int | None = None
        oom_killed = False

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE if capture_probe_stdout else subprocess.DEVNULL,
                stderr=subprocess.PIPE if capture_probe_stdout else subprocess.DEVNULL,
                close_fds=True,
            )
            try:
                out_b, err_b = proc.communicate(timeout=timeout_sec)
                rc = proc.returncode
                if capture_probe_stdout:
                    stdout_text = (out_b or b"").decode("utf-8", errors="replace")
                    stderr_text = (err_b or b"").decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_container(cname)
                try:
                    proc.communicate(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                rc = proc.returncode

            insp_rc, oom_killed = _inspect_container_state(cname)
            if insp_rc is not None:
                rc = insp_rc
        finally:
            _rm_container(cname)

        cache_after = hash_directory_tree(cache_dir) if cache_dir else None
        return {
            "container_name": cname,
            "image_digest": self.resolved_digest,
            "exit_code": rc,
            "oom_killed": oom_killed,
            "timed_out": timed_out,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "cache_sha256_before": cache_before,
            "cache_sha256_after": cache_after,
            "cache_intact": (cache_before == cache_after) if cache_dir else None,
            "probe_stdout": stdout_text if capture_probe_stdout else None,
            "probe_stderr": stderr_text if capture_probe_stdout else None,
        }

    def measure_cold_boot_latency(self, runs: int = 10) -> dict:
        """Measure cold container start + execution + teardown latency across N runs."""
        samples_ms: list[float] = []
        for i in range(runs):
            cname = f"cr-lat-{i}-{uuid.uuid4().hex[:8]}"
            cmd = self._docker_base_cmd(container_name=cname, remove_on_exit=True)
            cmd.extend(["-c", "/usr/bin/python3.12 -I -S -c 'print(1)'"])
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, capture_output=True, text=True, check=True, close_fds=True)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert proc.stdout.strip() == "1", f"unexpected output: {proc.stdout!r}"
            samples_ms.append(round(elapsed_ms, 2))

        ordered = sorted(samples_ms)
        n = len(ordered)
        p50 = ordered[n // 2] if n % 2 == 1 else round((ordered[n // 2 - 1] + ordered[n // 2]) / 2.0, 2)
        p95_idx = min(n - 1, max(0, int(0.95 * n + 0.9999) - 1))
        p95 = ordered[p95_idx]
        return {
            "runs": runs,
            "image_digest": self.resolved_digest,
            "samples_ms": samples_ms,
            "min_ms": ordered[0],
            "p50_ms": p50,
            "p95_ms": p95,
            "max_ms": ordered[-1],
            "mean_ms": round(sum(samples_ms) / n, 2),
        }
