"""Helpers for normalizing findings emitted by overlapping Semgrep rules."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any


def find_semgrep_executable(*, explicit: str | None = None,
                            project_root: Path | None = None) -> str | None:
    """Find Semgrep on PATH or alongside the active/project virtualenv Python."""
    if explicit:
        found = shutil.which(explicit)
        if found:
            return found
        candidate = Path(explicit)
        return str(candidate.resolve()) if candidate.is_file() else None

    found = shutil.which("semgrep")
    if found:
        return found

    executable_name = "semgrep.exe" if os.name == "nt" else "semgrep"
    scripts_dir = "Scripts" if os.name == "nt" else "bin"
    root = project_root or Path(__file__).resolve().parents[2]
    candidates = [
        Path(sys.executable).resolve().parent / executable_name,
        root / ".venv" / scripts_dir / executable_name,
    ]
    return next((str(candidate) for candidate in candidates if candidate.is_file()), None)


def group_overlapping_findings(records: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group same-file, same-CWE findings whose source spans overlap.

    A finding without an explicit span is treated as a one-line span. Findings
    merely close to one another are kept separate; this avoids collapsing two
    distinct sinks just because benchmark matching allows a line tolerance.
    """
    groups: list[list[dict[str, Any]]] = []
    for record in records:
        start = record.get("_span_start", record.get("line"))
        end = record.get("_span_end", record.get("line"))
        if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end < start:
            groups.append([record])
            continue

        matching = []
        for index, group in enumerate(groups):
            first = group[0]
            if first.get("file") != record.get("file") or first.get("cwe") != record.get("cwe"):
                continue
            overlaps_group = any(
                start <= other.get("_span_end", other.get("line", 0))
                and end >= other.get("_span_start", other.get("line", 0))
                for other in group
            )
            if overlaps_group:
                matching.append(index)

        if not matching:
            groups.append([record])
            continue

        first_index = matching[0]
        merged = list(groups[first_index]) + [record]
        for index in matching[1:]:
            merged.extend(groups[index])
        groups[first_index] = merged
        for index in reversed(matching[1:]):
            del groups[index]

    return groups
