#!/usr/bin/env python3
"""
G8 Failure-First Structured Log Formatter for contribute.sh check-runner.

Parses:
  - Go `go test -json` event streams (`--format go-json`)
  - Python `pytest` JSON reports, JUnit XML, and standard `pytest` text output (`--format pytest`)
  - Rust `cargo test` text output and libtest JSON streams (`--format rust`)
  - Auto-detected input (`--format auto`)

Guarantee (G8 — eliminating naive `tail -40` truncation):
  ALWAYS extracts and renders failing test names and exact `got != want` / `left != right` /
  `AssertionError` / panic diffs AT THE VERY TOP of the output, BEFORE any skipped-test list
  or compact passing-test count summary — so 100+ lines of passing test output printed later
  can NEVER hide or truncate an earlier test failure!
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


DIFF_SIGNAL_RE = re.compile(
    r"(?:got\b|want\b|expected\b|actual\b|!=|==|AssertionError|assert\s|panicked\s+at|"
    r"left:|right:|mismatch|diff|FATAL|ERROR|FAIL:|_test\.go:\d+:|test_.*\.py:\d+:)",
    re.IGNORECASE,
)

PYTEST_FAILED_LINE_RE = re.compile(r"^(?:FAILED|ERROR)\s+(\S+)(?:\s+-\s+(.*))?$")
PYTEST_TEST_RESULT_RE = re.compile(r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b")
PYTEST_SUMMARY_RE = re.compile(
    r"(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)\b",
    re.IGNORECASE,
)
PYTEST_FAILURE_HEADER_RE = re.compile(r"^_{3,}\s+(.+?)\s+_{3,}$")

RUST_TEST_LINE_RE = re.compile(r"^test\s+(\S+)(?:\s+-\s+.+?)?\s+\.\.\.\s+(ok|FAILED|ignored)\b")
RUST_FAIL_SECTION_RE = re.compile(r"^----\s+(.+?)\s+stdout\s+----$")


@dataclass
class FailureEntry:
    test: str
    package: str = ""
    diff_lines: list[str] = field(default_factory=list)
    output_lines: list[str] = field(default_factory=list)


@dataclass
class FormattedReport:
    runner: str
    status: str  # "pass" | "fail"
    passed_count: int
    failed_count: int
    skipped_count: int
    failures: list[FailureEntry] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    build_errors: list[str] = field(default_factory=list)
    summary_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "runner": self.runner,
            "status": self.status,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "skipped_count": self.skipped_count,
            "failures": [asdict(f) for f in self.failures],
            "skipped": self.skipped,
            "build_errors": self.build_errors,
            "summary_text": self.summary_text,
        }


def _extract_diff_lines(lines: list[str]) -> list[str]:
    diffs: list[str] = []
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        if s.startswith(("=== RUN", "=== PAUSE", "=== CONT", "--- PASS")):
            continue
        if DIFF_SIGNAL_RE.search(s):
            diffs.append(ln.rstrip())
    return diffs


def _parse_go_json(raw_text: str) -> FormattedReport:
    events: list[dict[str, Any]] = []
    raw_non_json: list[str] = []

    for line in raw_text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("{"):
            try:
                ev = json.loads(s)
                if isinstance(ev, dict) and "Action" in ev:
                    events.append(ev)
                    continue
            except json.JSONDecodeError:
                pass
        raw_non_json.append(line.rstrip())

    test_outputs: dict[tuple[str, str], list[str]] = {}
    pkg_outputs: dict[str, list[str]] = {}
    build_outputs: list[str] = []
    passed: set[tuple[str, str]] = set()
    failed_order: list[tuple[str, str]] = []
    failed_set: set[tuple[str, str]] = set()
    skipped: list[str] = []
    failed_pkgs: list[str] = []

    for ev in events:
        action = str(ev.get("Action", ""))
        pkg = str(ev.get("Package", ""))
        test = str(ev.get("Test", ""))
        out = ev.get("Output")

        if action == "build-output" and isinstance(out, str):
            line_clean = out.rstrip("\r\n")
            if line_clean:
                build_outputs.append(line_clean)
            continue
        if action == "build-fail":
            imp_pkg = str(ev.get("ImportPath") or pkg or "<build>")
            build_outputs.append(f"build failed: {imp_pkg}")
            continue

        if isinstance(out, str):
            for ol in out.splitlines():
                ol_clean = ol.rstrip("\r\n")
                if test:
                    test_outputs.setdefault((pkg, test), []).append(ol_clean)
                else:
                    pkg_outputs.setdefault(pkg, []).append(ol_clean)

        if test:
            key = (pkg, test)
            if action == "pass":
                passed.add(key)
            elif action == "fail":
                if key not in failed_set:
                    failed_set.add(key)
                    failed_order.append(key)
            elif action == "skip":
                label = f"{pkg} :: {test}" if pkg else test
                if label not in skipped:
                    skipped.append(label)
        else:
            if action == "fail" and pkg and pkg not in failed_pkgs:
                failed_pkgs.append(pkg)

    # Identify failing tests that have failing subtests so leaf subtests come first and
    # parent wrappers don't drown out exact leaf got != want diagnostics.
    failed_with_subfail: set[tuple[str, str]] = set()
    for pkg, tname in failed_order:
        if "/" in tname:
            parts = tname.split("/")
            for i in range(1, len(parts)):
                ancestor = (pkg, "/".join(parts[:i]))
                if ancestor in failed_set:
                    failed_with_subfail.add(ancestor)

    failures: list[FailureEntry] = []
    # Emit leaf failing tests first (preserving exact chronological failure order)
    ordered_keys = [k for k in failed_order if k not in failed_with_subfail] + [
        k for k in failed_order if k in failed_with_subfail
    ]

    for pkg, tname in ordered_keys:
        lines = test_outputs.get((pkg, tname), [])
        filtered = [
            ln for ln in lines
            if ln.strip() and not ln.strip().startswith(("=== RUN", "=== PAUSE", "=== CONT"))
        ]
        if (pkg, tname) in failed_with_subfail:
            # Skip parent wrapper if it only contains `--- FAIL: Parent (0.00s)` boilerplate
            non_header = [ln for ln in filtered if not ln.strip().startswith("--- FAIL:")]
            if not non_header:
                continue
            filtered = non_header
        diffs = _extract_diff_lines(filtered)
        failures.append(
            FailureEntry(
                test=tname,
                package=pkg,
                diff_lines=diffs,
                output_lines=filtered,
            )
        )

    # Package-level failure without individual failing test (e.g. panic in init/TestMain or build error)
    failed_pkgs_with_tests = {pkg for pkg, _ in failed_order}
    for pkg in failed_pkgs:
        if pkg not in failed_pkgs_with_tests:
            lines = [ln for ln in pkg_outputs.get(pkg, []) if ln.strip()]
            failures.append(
                FailureEntry(
                    test="<package-level-failure>",
                    package=pkg,
                    diff_lines=_extract_diff_lines(lines),
                    output_lines=lines,
                )
            )

    build_errors = build_outputs + [ln for ln in raw_non_json if ln.strip()]
    # Count leaf passed tests accurately
    passed_count = len(passed)
    failed_count = len(failures)
    status = "fail" if (failed_count > 0 or len(build_errors) > 0 or len(failed_pkgs) > 0) else "pass"

    return FormattedReport(
        runner="go-json",
        status=status,
        passed_count=passed_count,
        failed_count=failed_count,
        skipped_count=len(skipped),
        failures=failures,
        skipped=skipped,
        build_errors=build_errors,
    )


def _parse_pytest_json(data: dict[str, Any]) -> FormattedReport:
    tests = data.get("tests") or []
    failures: list[FailureEntry] = []
    skipped: list[str] = []
    passed_count = 0

    for item in tests:
        if not isinstance(item, dict):
            continue
        nodeid = str(item.get("nodeid") or item.get("name") or "<unknown>")
        outcome = str(item.get("outcome") or "").lower()
        if outcome == "passed":
            passed_count += 1
        elif outcome == "skipped":
            skipped.append(nodeid)
        elif outcome in ("failed", "error"):
            lines: list[str] = []
            for phase in ("setup", "call", "teardown"):
                ph = item.get(phase)
                if not isinstance(ph, dict):
                    continue
                crash = ph.get("crash")
                if isinstance(crash, dict) and crash.get("message"):
                    lines.append(str(crash["message"]))
                longrepr = ph.get("longrepr")
                if isinstance(longrepr, str) and longrepr.strip():
                    lines.extend(longrepr.splitlines())
                elif isinstance(longrepr, dict):
                    reprcrash = longrepr.get("reprcrash")
                    if isinstance(reprcrash, dict) and reprcrash.get("message"):
                        lines.append(str(reprcrash["message"]))
            if not lines and item.get("message"):
                lines.extend(str(item["message"]).splitlines())
            failures.append(
                FailureEntry(
                    test=nodeid,
                    package=nodeid.split("::", 1)[0] if "::" in nodeid else "",
                    diff_lines=_extract_diff_lines(lines),
                    output_lines=lines,
                )
            )

    summary = data.get("summary")
    if isinstance(summary, dict) and passed_count == 0 and isinstance(summary.get("passed"), int):
        passed_count = summary["passed"]

    status = "fail" if failures else "pass"
    return FormattedReport(
        runner="pytest-json",
        status=status,
        passed_count=passed_count,
        failed_count=len(failures),
        skipped_count=len(skipped),
        failures=failures,
        skipped=skipped,
    )


def _parse_junit_xml(raw_text: str) -> FormattedReport:
    root = ET.fromstring(raw_text.strip())
    testcases = list(root.iter("testcase"))
    failures: list[FailureEntry] = []
    skipped: list[str] = []
    passed_count = 0

    for tc in testcases:
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "<unknown>")
        full_name = f"{classname}::{name}" if classname else name
        fail_el = tc.find("failure")
        err_el = tc.find("error")
        skip_el = tc.find("skipped")
        if fail_el is not None or err_el is not None:
            el = fail_el if fail_el is not None else err_el
            lines: list[str] = []
            msg = el.attrib.get("message", "").strip()
            if msg:
                lines.append(msg)
            if el.text and el.text.strip():
                lines.extend(el.text.strip().splitlines())
            failures.append(
                FailureEntry(
                    test=full_name,
                    package=classname,
                    diff_lines=_extract_diff_lines(lines),
                    output_lines=lines,
                )
            )
        elif skip_el is not None:
            skipped.append(full_name)
        else:
            passed_count += 1

    return FormattedReport(
        runner="junit-xml",
        status="fail" if failures else "pass",
        passed_count=passed_count,
        failed_count=len(failures),
        skipped_count=len(skipped),
        failures=failures,
        skipped=skipped,
    )


def _parse_pytest_text(raw_text: str) -> FormattedReport:
    lines = raw_text.splitlines()
    failure_blocks: dict[str, list[str]] = {}
    failure_block_order: list[str] = []
    short_failures: dict[str, str] = {}
    short_failure_order: list[str] = []
    passed_nodes: set[str] = set()
    skipped: list[str] = []
    summary_counts: dict[str, int] = {}

    in_failures_section = False
    cur_header: str | None = None

    for line in lines:
        stripped = line.strip()

        if re.match(r"^=+\s*FAILURES\s*=+$", stripped) or re.match(r"^=+\s*ERRORS\s*=+$", stripped):
            in_failures_section = True
            cur_header = None
            continue

        if in_failures_section and re.match(r"^=+\s*(?:short test summary info|warnings summary|PASSES|.+?\s+in\s+[\d.]+s)\s*=*$", stripped):
            in_failures_section = False
            cur_header = None

        if in_failures_section:
            hm = PYTEST_FAILURE_HEADER_RE.match(stripped)
            if hm:
                cur_header = hm.group(1).strip()
                if cur_header not in failure_blocks:
                    failure_blocks[cur_header] = []
                    failure_block_order.append(cur_header)
                continue
            if cur_header is not None:
                failure_blocks[cur_header].append(line.rstrip())
            continue

        m_res = PYTEST_TEST_RESULT_RE.match(stripped)
        if m_res:
            nodeid, outcome = m_res.group(1), m_res.group(2)
            if outcome == "PASSED":
                passed_nodes.add(nodeid)
            elif outcome == "SKIPPED":
                if nodeid not in skipped:
                    skipped.append(nodeid)
            elif outcome in ("FAILED", "ERROR"):
                if nodeid not in short_failures:
                    short_failures[nodeid] = ""
                    short_failure_order.append(nodeid)
            continue

        m_fail = PYTEST_FAILED_LINE_RE.match(stripped)
        if m_fail:
            nodeid = m_fail.group(1)
            msg = (m_fail.group(2) or "").strip()
            if nodeid not in short_failures:
                short_failure_order.append(nodeid)
            if msg or nodeid not in short_failures:
                short_failures[nodeid] = msg
            continue

        if stripped.startswith("=") and stripped.endswith("="):
            for cnt_str, kind in PYTEST_SUMMARY_RE.findall(stripped):
                k = kind.lower().rstrip("s")
                summary_counts[k] = int(cnt_str)

    failures: list[FailureEntry] = []
    matched_blocks: set[str] = set()

    for nodeid in short_failure_order:
        # Match detailed failure block by full suffix or function name
        short_name = nodeid.split("::")[-1]
        block_lines: list[str] = []
        for hdr in failure_block_order:
            if hdr == nodeid or hdr == short_name or nodeid.endswith("::" + hdr) or hdr.replace(".", "::").endswith(short_name):
                block_lines = list(failure_blocks[hdr])
                matched_blocks.add(hdr)
                break
        msg = short_failures.get(nodeid, "")
        if msg and not any(msg in bl for bl in block_lines):
            block_lines.append(msg)
        # Put pytest `E   ...` assertion lines first in diff_lines
        e_lines = [ln.rstrip() for ln in block_lines if ln.lstrip().startswith("E ")]
        other_diffs = [ln for ln in _extract_diff_lines(block_lines) if ln not in e_lines]
        failures.append(
            FailureEntry(
                test=nodeid,
                package=nodeid.split("::", 1)[0] if "::" in nodeid else "",
                diff_lines=e_lines + other_diffs,
                output_lines=[ln for ln in block_lines if ln.strip()],
            )
        )

    for hdr in failure_block_order:
        if hdr in matched_blocks:
            continue
        block_lines = [ln for ln in failure_blocks[hdr] if ln.strip()]
        e_lines = [ln.rstrip() for ln in block_lines if ln.lstrip().startswith("E ")]
        other_diffs = [ln for ln in _extract_diff_lines(block_lines) if ln not in e_lines]
        failures.append(
            FailureEntry(
                test=hdr,
                package="",
                diff_lines=e_lines + other_diffs,
                output_lines=block_lines,
            )
        )

    passed_count = max(len(passed_nodes), summary_counts.get("passed", 0))
    failed_count = max(len(failures), summary_counts.get("failed", 0) + summary_counts.get("error", 0))
    skipped_count = max(len(skipped), summary_counts.get("skipped", 0))
    status = "fail" if failed_count > 0 else "pass"

    return FormattedReport(
        runner="pytest",
        status=status,
        passed_count=passed_count,
        failed_count=len(failures) if failures else failed_count,
        skipped_count=skipped_count,
        failures=failures,
        skipped=skipped,
    )


def _parse_rust_output(raw_text: str) -> FormattedReport:
    # 1. Check for libtest JSON lines first
    json_events: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        s = line.strip()
        if s.startswith("{"):
            try:
                ev = json.loads(s)
                if isinstance(ev, dict) and ev.get("type") in ("suite", "test"):
                    json_events.append(ev)
            except json.JSONDecodeError:
                pass

    if json_events:
        passed_count = 0
        skipped: list[str] = []
        failures: list[FailureEntry] = []
        for ev in json_events:
            if ev.get("type") != "test":
                continue
            event = str(ev.get("event", ""))
            name = str(ev.get("name", "<unknown>"))
            if event == "ok":
                passed_count += 1
            elif event == "ignored":
                skipped.append(name)
            elif event == "failed":
                out_lines = [ln.rstrip() for ln in str(ev.get("stdout", "")).splitlines() if ln.strip()]
                failures.append(
                    FailureEntry(
                        test=name,
                        package="",
                        diff_lines=_extract_diff_lines(out_lines),
                        output_lines=out_lines,
                    )
                )
        return FormattedReport(
            runner="rust-json",
            status="fail" if failures else "pass",
            passed_count=passed_count,
            failed_count=len(failures),
            skipped_count=len(skipped),
            failures=failures,
            skipped=skipped,
        )

    # 2. Standard `cargo test` text output (handles multiple test binaries & interleaved output)
    passed_count = 0
    skipped: list[str] = []
    failed_names: list[str] = []
    fail_blocks: dict[str, list[str]] = {}
    build_errors: list[str] = []

    lines = raw_text.splitlines()
    cur_fail_test: str | None = None
    in_compile_error = False

    for line in lines:
        stripped = line.strip()

        m_sec = RUST_FAIL_SECTION_RE.match(stripped)
        if m_sec:
            cur_fail_test = m_sec.group(1).strip()
            fail_blocks.setdefault(cur_fail_test, [])
            if cur_fail_test not in failed_names:
                failed_names.append(cur_fail_test)
            continue

        if cur_fail_test is not None:
            if stripped == "failures:" or stripped.startswith("test result:"):
                cur_fail_test = None
            else:
                fail_blocks[cur_fail_test].append(line.rstrip())
                continue

        m_test = RUST_TEST_LINE_RE.match(stripped)
        if m_test:
            tname, outcome = m_test.group(1), m_test.group(2)
            if outcome == "ok":
                passed_count += 1
            elif outcome == "ignored":
                skipped.append(tname)
            elif outcome == "FAILED":
                if tname not in failed_names:
                    failed_names.append(tname)
            continue

        if re.match(r"^error(?:\[E\d+\])?:", stripped):
            in_compile_error = True
            build_errors.append(line.rstrip())
        elif in_compile_error:
            if stripped == "" or stripped.startswith(("running ", "Compiling ", "Finished ")):
                in_compile_error = False
            else:
                build_errors.append(line.rstrip())

    failures: list[FailureEntry] = []
    for name in failed_names:
        block = [ln for ln in fail_blocks.get(name, []) if ln.strip()]
        failures.append(
            FailureEntry(
                test=name,
                package="",
                diff_lines=_extract_diff_lines(block),
                output_lines=block,
            )
        )

    status = "fail" if (failures or build_errors) else "pass"
    return FormattedReport(
        runner="rust",
        status=status,
        passed_count=passed_count,
        failed_count=len(failures),
        skipped_count=len(skipped),
        failures=failures,
        skipped=skipped,
        build_errors=build_errors,
    )


def _detect_format(raw_text: str) -> str:
    stripped = raw_text.lstrip()
    if stripped.startswith("<?xml") or stripped.startswith("<testsuite") or stripped.startswith("<testsuites"):
        return "junit-xml"

    # Check if top-level JSON document (pytest-json-report)
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict) and "tests" in doc:
                return "pytest-json"
        except json.JSONDecodeError:
            pass

    # Inspect line-oriented JSON streams
    go_json_hits = 0
    rust_json_hits = 0
    for line in raw_text.splitlines()[:50]:
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict):
            if "Action" in ev and ("Package" in ev or "ImportPath" in ev):
                go_json_hits += 1
            elif ev.get("type") in ("suite", "test") and "event" in ev:
                rust_json_hits += 1
    if go_json_hits > 0:
        return "go-json"
    if rust_json_hits > 0:
        return "rust"

    # Heuristics for text outputs
    if "test result:" in raw_text or RUST_FAIL_SECTION_RE.search(raw_text) or any(
        RUST_TEST_LINE_RE.match(ln.strip()) for ln in raw_text.splitlines()[:200]
    ):
        return "rust"

    if (
        "=== FAILURES ===" in raw_text
        or "short test summary info" in raw_text
        or "pytest" in raw_text.lower()
        or any(PYTEST_TEST_RESULT_RE.match(ln.strip()) or PYTEST_FAILED_LINE_RE.match(ln.strip()) for ln in raw_text.splitlines()[:200])
    ):
        return "pytest"

    return "generic"


def _parse_generic(raw_text: str) -> FormattedReport:
    lines = [ln.rstrip() for ln in raw_text.splitlines() if ln.strip()]
    diffs = _extract_diff_lines(lines)
    failures: list[FailureEntry] = []
    if diffs:
        failures.append(
            FailureEntry(
                test="<unstructured-output>",
                package="",
                diff_lines=diffs,
                output_lines=lines,
            )
        )
    return FormattedReport(
        runner="generic",
        status="fail" if failures else "pass",
        passed_count=0,
        failed_count=len(failures),
        skipped_count=0,
        failures=failures,
    )


def render_failure_first_summary(
    report: FormattedReport,
    max_chars: int = 8000,
    max_lines_per_test: int = 40,
) -> str:
    """
    Render the G8 failure-first summary string.
    CRITICAL INVARIANT: Failing test names and their `got != want` / assertion diffs
    are ALWAYS emitted FIRST (lines 2..N), NEVER pushed below passing test output!
    """
    out_lines: list[str] = [
        f"[FAILURE-FIRST SUMMARY] runner={report.runner} status={report.status.upper()} "
        f"failed={report.failed_count} skipped={report.skipped_count} passed={report.passed_count}"
    ]

    # 1. Build/compilation errors FIRST if any
    if report.build_errors:
        out_lines.append("")
        out_lines.append("BUILD / TOOLCHAIN ERRORS:")
        for bl in report.build_errors[:max_lines_per_test]:
            out_lines.append(f"  {bl}")

    # 2. Every failing test and its exact assertion / got != want lines IMMEDIATELY NEXT
    if report.failures:
        out_lines.append("")
        out_lines.append("FAILING TESTS (SURFACED FIRST):")
        for idx, entry in enumerate(report.failures, start=1):
            pkg_prefix = f"{entry.package} :: " if entry.package and not entry.test.startswith(entry.package) else ""
            out_lines.append(f"  [{idx}] FAIL: {pkg_prefix}{entry.test}")

            # Prefer explicit diff/assertion lines first, then remaining diagnostic lines without duplicating
            ordered_diag: list[str] = []
            seen: set[str] = set()
            for dl in entry.diff_lines:
                if dl not in seen:
                    seen.add(dl)
                    ordered_diag.append(dl)
            for ol in entry.output_lines:
                if ol not in seen:
                    seen.add(ol)
                    ordered_diag.append(ol)

            if not ordered_diag:
                out_lines.append("      (no diagnostic output captured)")
            else:
                for dl in ordered_diag[:max_lines_per_test]:
                    out_lines.append(f"      {dl}")
                if len(ordered_diag) > max_lines_per_test:
                    out_lines.append(
                        f"      ... ({len(ordered_diag) - max_lines_per_test} additional lines truncated)"
                    )

    # 3. Skipped tests (forbidden in contribute.sh)
    if report.skipped:
        out_lines.append("")
        out_lines.append(f"SKIPPED TESTS ({len(report.skipped)} — FORBIDDEN):")
        for sk in report.skipped[:25]:
            out_lines.append(f"  - SKIP: {sk}")
        if len(report.skipped) > 25:
            out_lines.append(f"  ... ({len(report.skipped) - 25} more skipped)")

    # 4. Compact passing summary strictly LAST
    out_lines.append("")
    out_lines.append(
        f"PASSING SUMMARY: {report.passed_count} passed "
        "(verbose passing test logs omitted so failure diffs stay at top)"
    )

    text = "\n".join(out_lines)
    if len(text) > max_chars:
        marker = "\n... [G8 budget reached; earliest failing test diffs preserved above]\n"
        keep = max(256, max_chars - len(marker))
        text = text[:keep].rstrip() + marker
    return text


def format_test_output(
    raw_text: str,
    fmt: str = "auto",
    max_chars: int = 8000,
    max_lines_per_test: int = 40,
) -> FormattedReport:
    resolved = _detect_format(raw_text) if fmt == "auto" else fmt

    if resolved == "go-json":
        report = _parse_go_json(raw_text)
    elif resolved == "pytest-json":
        report = _parse_pytest_json(json.loads(raw_text))
    elif resolved == "junit-xml":
        report = _parse_junit_xml(raw_text)
    elif resolved == "pytest":
        # Allow `--format pytest` to automatically accept pytest JSON or JUnit XML too!
        st = raw_text.lstrip()
        if st.startswith("<?xml") or st.startswith("<testsuite") or st.startswith("<testsuites"):
            report = _parse_junit_xml(raw_text)
        elif st.startswith("{"):
            try:
                doc = json.loads(st)
                if isinstance(doc, dict) and "tests" in doc:
                    report = _parse_pytest_json(doc)
                else:
                    report = _parse_pytest_text(raw_text)
            except json.JSONDecodeError:
                report = _parse_pytest_text(raw_text)
        else:
            report = _parse_pytest_text(raw_text)
    elif resolved in ("rust", "rust-json"):
        report = _parse_rust_output(raw_text)
    else:
        report = _parse_generic(raw_text)

    report.summary_text = render_failure_first_summary(
        report,
        max_chars=max_chars,
        max_lines_per_test=max_lines_per_test,
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="G8 Failure-First Structured Log Formatter (Go / pytest / Rust)"
    )
    parser.add_argument(
        "--format",
        default="auto",
        choices=["auto", "go-json", "pytest", "pytest-json", "junit-xml", "rust", "generic"],
        help="Input test log format (default: auto)",
    )
    parser.add_argument("--input", default="", help="Input log file path (default: stdin)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    parser.add_argument("--max-chars", type=int, default=8000, help="Max summary character budget")
    parser.add_argument("--max-lines-per-test", type=int, default=40, help="Max diagnostic lines per failing test")
    parser.add_argument(
        "--fail-on-skip",
        action="store_true",
        help="Exit non-zero if any skipped tests are detected",
    )
    ns = parser.parse_args(argv)

    raw_text = Path(ns.input).read_text(encoding="utf-8", errors="replace") if ns.input else sys.stdin.read()
    report = format_test_output(
        raw_text,
        fmt=ns.format,
        max_chars=ns.max_chars,
        max_lines_per_test=ns.max_lines_per_test,
    )

    if ns.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.summary_text)

    if report.status != "pass":
        return 1
    if ns.fail_on_skip and report.skipped_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
