#!/usr/bin/env python3
"""
Minimal single-case isolated Python PR worker executed INSIDE a per-case ephemeral container.

Security properties:
- Invoked with `python3.12 -I -S` directly under container PID 1 (`docker-init`), with NO
  in-container parent Python worker (`ppid == 1`, zero `/proc/<ppid>/fd/3` protocol FD!).
- Receives ONLY a single case's raw `args` JSON on stdin — NEVER future cases, NEVER nonces,
  NEVER expected outputs, NEVER verdict logic.
- Immediately duplicates FD 1 (container stdout) onto a randomized high FD (64..120) and
  redirects FD 0 (stdin), FD 1 (stdout), and FD 2 (stderr) to `/dev/null` BEFORE importing
  any untrusted PR code, so forged TAP/JUnit XML, secret canary prints, and stray stderr are
  silently dropped.
- Writes ONLY `{"ok": true, "value": <val>}` (or `{"ok": false, "error": ...}`) once after
  the PR function cleanly returns; premature `os._exit(0)` emits 0 bytes so the outer trusted
  host harness classifies the case as `crash` over its unwritable `IsolatedVerdictPipe`.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import random
import sys


def run_single_case(module_path: str, func_name: str) -> int:
    # Read the single case's raw arguments from stdin and immediately redirect FD 0
    # to /dev/null BEFORE importing any untrusted PR code.
    raw_in = sys.stdin.read().strip()
    args = json.loads(raw_in) if raw_in else []
    devnull_r = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull_r, 0)
    os.close(devnull_r)

    # Move real container stdout to a randomized high FD and redirect FD 1 & 2 to /dev/null
    # so PR print()/stdout/forged TAP/JUnit XML cannot enter the protocol stream.
    proto_fd = random.randint(64, 120)
    os.dup2(1, proto_fd)
    os.set_inheritable(proto_fd, False)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull_fd, 1)
    os.dup2(devnull_fd, 2)
    os.close(devnull_fd)

    # Ensure cwd and /workspace are excluded from sys.path (defense-in-depth with -I -S).
    sys.path = [p for p in sys.path if p and p != os.getcwd() and not p.startswith("/workspace")]

    spec = importlib.util.spec_from_file_location("_untrusted_pr_module", module_path)
    if spec is None or spec.loader is None:
        payload = json.dumps({"ok": False, "error": "module_load_failed"}) + "\n"
    else:
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
            fn = getattr(mod, func_name)
            if isinstance(args, list):
                val = fn(*args)
            elif isinstance(args, dict):
                val = fn(**args)
            else:
                val = fn(args)
            payload = json.dumps({"ok": True, "value": val}) + "\n"
        except Exception as exc:
            payload = json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}) + "\n"

    with os.fdopen(proto_fd, "w", encoding="utf-8") as out:
        out.write(payload)
        out.flush()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Single-case isolated Python PR worker")
    parser.add_argument("--module-path", required=True, help="Absolute path to Python module inside /workspace")
    parser.add_argument("--func", required=True, help="Exported callable name inside module")
    ns = parser.parse_args()
    return run_single_case(ns.module_path, ns.func)


if __name__ == "__main__":
    raise SystemExit(main())
