# SPDX-License-Identifier: MIT
"""Parser and non-destructive stub merger for Box64 wrapped*_private.h files."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from .elf_parser import ElfSymbol

FUNCTION_MACROS = frozenset(
    {"GO", "GO2", "GOD", "GOM", "GOS", "GOSM", "GOW", "GOW2", "GOWD", "GOWM", "GOWS", "GOWSM"}
)
DATA_MACROS = frozenset({"DATA", "DATAB", "DATAM", "DATAR", "DATAV"})
WEAK_MACROS = frozenset({"GOW", "GOW2", "GOWD", "GOWM", "GOWS", "GOWSM", "DATAV"})

_MACRO_RE = re.compile(
    r"^\s*(?P<comment>//\s*)?"
    r"(?P<macro>GO(?:W?(?:SM|[2DMS])?)|DATA[BMVR]?)"
    r"\s*\(\s*(?P<sym>[^,\s)]+)\s*(?:,(?P<rest>.*))?$"
)
_IF_RE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef)\b")
_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")


@dataclass(frozen=True)
class HeaderEntry:
    """A single GO*/DATA* entry parsed from a Box64 wrapped*_private.h file."""

    symbol: str
    macro: str
    kind: str  # "func" or "data"
    is_weak: bool
    is_commented: bool
    has_signature: bool
    line_number: int
    raw_line: str


@dataclass(frozen=True)
class PrivateHeader:
    """Parsed view of a Box64 wrapped*_private.h header."""

    path: str
    entries: list[HeaderEntry]
    active_by_symbol: dict[str, list[HeaderEntry]]
    commented_by_symbol: dict[str, list[HeaderEntry]]

    @property
    def all_symbols(self) -> set[str]:
        return set(self.active_by_symbol) | set(self.commented_by_symbol)


def _has_signature_payload(rest: str | None) -> bool:
    if not rest:
        return False
    # Strip trailing C++ comment if present outside quotes.
    cleaned = rest.split("//", 1)[0].strip()
    if cleaned.endswith(")"):
        cleaned = cleaned[:-1].strip()
    return bool(cleaned)


def parse_private_header_text(text: str, path: str = "<memory>") -> PrivateHeader:
    """Parse active and commented GO*/DATA* entries from private header text."""
    entries: list[HeaderEntry] = []
    active_by_symbol: dict[str, list[HeaderEntry]] = {}
    commented_by_symbol: dict[str, list[HeaderEntry]] = {}

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        match = _MACRO_RE.match(raw_line)
        if not match:
            continue
        macro = match.group("macro")
        if macro not in FUNCTION_MACROS and macro not in DATA_MACROS:
            continue
        symbol = match.group("sym")
        is_commented = match.group("comment") is not None
        kind = "func" if macro in FUNCTION_MACROS else "data"
        entry = HeaderEntry(
            symbol=symbol,
            macro=macro,
            kind=kind,
            is_weak=macro in WEAK_MACROS,
            is_commented=is_commented,
            has_signature=_has_signature_payload(match.group("rest")),
            line_number=lineno,
            raw_line=raw_line,
        )
        entries.append(entry)
        target_map = commented_by_symbol if is_commented else active_by_symbol
        target_map.setdefault(symbol, []).append(entry)

    return PrivateHeader(
        path=path,
        entries=entries,
        active_by_symbol=active_by_symbol,
        commented_by_symbol=commented_by_symbol,
    )


def parse_private_header(path: str | Path) -> PrivateHeader:
    """Parse a Box64 wrapped*_private.h file from disk."""
    header_path = Path(path)
    text = header_path.read_text(encoding="utf-8", errors="replace")
    return parse_private_header_text(text, path=str(header_path))


def _sort_key(symbol: str) -> tuple[str, str]:
    return (symbol.lstrip("_").lower(), symbol.lower())


def merge_stubs(
    original_text: str,
    missing_symbols: list[ElfSymbol],
    *,
    mode: str = "sorted",
) -> str:
    """Merge wrapperhelper stub lines into a copy of wrapped*_private.h text.

    Modes:
      - "sorted": insert each stub in case-insensitive alphabetical order at
        top-level preprocessor depth (outside #ifdef blocks), preserving the
        4-line SPDX/#if header guard and all existing comments/directives.
      - "append": append missing stubs cleanly at the end of the file.
    """
    if not missing_symbols:
        return original_text

    if mode not in ("sorted", "append"):
        raise ValueError(f"Unsupported merge mode: {mode!r}")

    newline = "\r\n" if "\r\n" in original_text else "\n"
    trailing_newline = original_text.endswith(("\n", "\r\n"))
    lines = original_text.splitlines()
    stubs = [sym.to_wrapperhelper_stub() for sym in missing_symbols]

    if mode == "append":
        out = list(lines)
        if out and out[-1].strip() != "":
            out.append("")
        out.extend(stubs)
        result = newline.join(out)
        return result + (newline if trailing_newline or not original_text else "")

    # Identify the initial header guard (#if !(defined(GO) ... ) #endif) so we
    # never insert stubs above it.
    guard_end = 0
    if_depth = 0
    for idx, line in enumerate(lines[:10]):
        if _IF_RE.match(line):
            if_depth += 1
        elif _ENDIF_RE.match(line):
            if_depth = max(0, if_depth - 1)
            if if_depth == 0:
                guard_end = idx + 1
                break

    # Collect top-level anchor points (line_index, symbol_key) after the guard.
    anchors: list[tuple[int, tuple[str, str]]] = []
    depth = 0
    for idx in range(guard_end, len(lines)):
        line = lines[idx]
        if _IF_RE.match(line):
            depth += 1
            continue
        if _ENDIF_RE.match(line):
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            match = _MACRO_RE.match(line)
            if match:
                anchors.append((idx, _sort_key(match.group("sym"))))

    # Map each stub to an insertion index (before the first top-level anchor
    # whose sort key exceeds the stub's sort key, or at EOF).
    insertions: dict[int, list[str]] = {}
    for sym in sorted(missing_symbols, key=lambda s: _sort_key(s.key)):
        skey = _sort_key(sym.key)
        target_idx = len(lines)
        for anchor_idx, anchor_key in anchors:
            if skey < anchor_key:
                target_idx = anchor_idx
                break
        insertions.setdefault(target_idx, []).append(sym.to_wrapperhelper_stub())

    out_lines: list[str] = []
    for idx, line in enumerate(lines):
        if idx in insertions:
            out_lines.extend(insertions[idx])
        out_lines.append(line)
    if len(lines) in insertions:
        out_lines.extend(insertions[len(lines)])

    result = newline.join(out_lines)
    return result + (newline if trailing_newline or not original_text else "")
