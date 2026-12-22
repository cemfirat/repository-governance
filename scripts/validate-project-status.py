#!/usr/bin/env python3
"""Check the portable structure of a PROJECT-STATUS Markdown file."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REQUIRED_HEADINGS = (
    "## 1. Ziel und geltende Entscheidungen",
    "## 2. Nachgewiesener Zustand",
    "## 3. Meilensteine und Akzeptanz",
    "## 4. Pflegevertrag",
)

REQUIRED_MARKERS = (
    "**Stand / geprüft am:**",
    "**belegter Default-Commit:**",
    "**Aktives Issue / Arbeitsauftrag:**",
    "| Quelle / Default-Branch |",
    "| Implementiert / Test |",
    "| Branch-CI / PR-CI / Merge |",
    "| Veröffentlichung / Signatur |",
    "| Installation / Deployment |",
    "| Backup / Restore / Isolation |",
    "| Browser / Rollen / Fachabnahme |",
    "**Ausdrücklich nicht belegt:**",
    "**Fertig:**",
    "**Offen / Blockiert:**",
    "**Nächste zulässige Aktion:**",
    "**Nicht verändert:**",
)


def visible_markdown_lines(text: str) -> list[str]:
    """Exclude examples and comments that are not rendered as document content."""
    text = re.sub(
        r"<!--.*?-->",
        lambda match: "\n" * match.group().count("\n"),
        text,
        flags=re.DOTALL,
    )
    text = re.sub(r"<!--.*\Z", "", text, flags=re.DOTALL)

    visible: list[str] = []
    fence_character = ""
    fence_length = 0
    for line in text.splitlines():
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence_character:
            if re.fullmatch(
                rf" {{0,3}}{re.escape(fence_character)}{{{fence_length},}}\s*",
                line,
            ):
                fence_character = ""
                fence_length = 0
            continue
        if fence:
            fence_character = fence.group(1)[0]
            fence_length = len(fence.group(1))
            continue
        if re.match(r"^(?: {4}|\t)", line) or re.match(r"^ {0,3}>", line):
            continue
        line = re.sub(r"(`+).*?\1", "", line)
        visible.append(line.strip())
    return visible


def table_body_labels(lines: list[str]) -> set[str]:
    """Find first-column labels in three-column Markdown table bodies."""
    def cells(line: str) -> list[str]:
        if not line.startswith("|"):
            return []
        parts = re.split(r"(?<!\\)\|", line)[1:]
        if parts and not parts[-1].strip():
            parts.pop()
        return [part.strip() for part in parts]

    labels: set[str] = set()
    in_table = False
    for index, line in enumerate(lines):
        row = cells(line)
        if in_table and len(row) == 3:
            labels.add(row[0])
            continue
        in_table = False
        if index + 1 >= len(lines) or len(row) != 3 or not all(row):
            continue
        delimiter = cells(lines[index + 1])
        if len(delimiter) == 3 and all(
            re.fullmatch(r":?-{3,}:?", cell) for cell in delimiter
        ):
            in_table = True
    labels.difference_update({"---", ":---", "---:", ":---:"})
    return labels


def validate_status_text(text: str) -> list[str]:
    """Return structural errors without asserting that any evidence is true."""
    lines = visible_markdown_lines(text)
    errors = [
        f"missing required heading: {heading}"
        for heading in REQUIRED_HEADINGS
        if heading not in lines
    ]

    heading_positions = [
        lines.index(heading) if heading in lines else -1
        for heading in REQUIRED_HEADINGS
    ]
    present_positions = [position for position in heading_positions if position >= 0]
    if present_positions != sorted(present_positions):
        errors.append("required headings are not in the expected order")

    section_ranges = {
        "preamble": (0, heading_positions[0] if heading_positions[0] >= 0 else len(lines)),
        REQUIRED_HEADINGS[1]: (
            heading_positions[1] + 1,
            heading_positions[2] if heading_positions[2] >= 0 else len(lines),
        ),
        REQUIRED_HEADINGS[2]: (
            heading_positions[2] + 1,
            heading_positions[3] if heading_positions[3] >= 0 else len(lines),
        ),
    }
    marker_sections = {
        **{marker: "preamble" for marker in REQUIRED_MARKERS[:3]},
        **{marker: REQUIRED_HEADINGS[1] for marker in REQUIRED_MARKERS[3:11]},
        **{marker: REQUIRED_HEADINGS[2] for marker in REQUIRED_MARKERS[11:]},
    }
    for marker, section in marker_sections.items():
        start, end = section_ranges[section]
        section_lines = lines[start:end]
        if marker.startswith("|"):
            label = marker.strip("| ")
            found = label in table_body_labels(section_lines)
        elif section == "preamble" and marker == "**belegter Default-Commit:**":
            found = any(
                line.startswith(marker) or f"; {marker}" in line
                for line in section_lines
            )
        else:
            found = any(line.startswith(marker) for line in section_lines)
        if not found:
            errors.append(f"missing required status field: {marker}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Check PROJECT-STATUS Markdown structure only; this does not verify "
            "commits, CI, deployments, installations, or acceptance."
        )
    )
    parser.add_argument("path", type=Path, help="path to a PROJECT-STATUS Markdown file")
    args = parser.parse_args()

    try:
        text = args.path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"error: cannot read {args.path}: {exc}", file=sys.stderr)
        return 2

    errors = validate_status_text(text)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"PROJECT-STATUS structure OK: {args.path}")
    print("No source, CI, deployment, installation, or acceptance claims were verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
