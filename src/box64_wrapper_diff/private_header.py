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
_IF_RE = re.compile(r"^\s*#\s*(?P<kind>ifdef|ifndef|if)\s+(?P<expr>.+?)\s*$")
_ELIF_RE = re.compile(r"^\s*#\s*elif\s+(?P<expr>.+?)\s*$")
_ELSE_RE = re.compile(r"^\s*#\s*else\b")
_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")
_CUSTOM_STRUCT_RE = re.compile(r"^\s*//%S\s+([A-Za-z0-9])\b")

# Exact Box64 / Box32 signature alphabets from rebuild_wrappers.py & rebuild_wrappers_32.py
BOX64_SIG_TYPES = frozenset(
    "EvcwiICWuUfdDlLpVOSNHPAxXYb01"
)
BOX64_CALL_CONVS = frozenset("FW")

BOX32_SIG_TYPES = frozenset(
    "EvcwiICWuUfdDKlLphHaAVOS2PNMsrbB_tXn"
)
BOX32_CALL_CONVS = frozenset("EF")
SRET_MACROS = frozenset({"GOS", "GOWS", "GOSM", "GOWSM"})
RAW_PASSTHROUGH_MACROS = frozenset({"GO", "GOW"})
PAGESIZE_SENSITIVE_FUNCS = frozenset(
    {"madvise", "__madvise", "posix_madvise", "mmap", "mmap64", "munmap", "mprotect", "mremap"}
)
_VALIST_PRINTF_RE = re.compile(
    r"(?:vprintf|vfprintf|vsprintf|vsnprintf|vdprintf|vasprintf|"
    r"vscanf|vfscanf|vsscanf|vwprintf|vswprintf|vfwprintf)",
    re.IGNORECASE,
)
_ITIMERSPEC_SHORT_TOKENS = ("rLL_", "RLL_", "bLL_", "BLL_")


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
    signature: str | None = None
    condition: str | None = None


@dataclass(frozen=True)
class LintFinding:
    """A single static lint finding for a Box64 wrapped*_private.h header."""

    code: str
    severity: str  # "error" or "warning"
    symbol: str
    line_number: int
    message: str
    macro: str | None = None
    signature: str | None = None
    condition: str | None = None

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "code": self.code,
            "severity": self.severity,
            "symbol": self.symbol,
            "line_number": self.line_number,
            "message": self.message,
        }
        if self.macro is not None:
            out["macro"] = self.macro
        if self.signature is not None:
            out["signature"] = self.signature
        if self.condition is not None:
            out["condition"] = self.condition
        return out


@dataclass(frozen=True)
class PrivateHeader:
    """Parsed view of a Box64 wrapped*_private.h header."""

    path: str
    entries: list[HeaderEntry]
    active_by_symbol: dict[str, list[HeaderEntry]]
    commented_by_symbol: dict[str, list[HeaderEntry]]
    custom_struct_letters: frozenset[str] = frozenset()

    @property
    def all_symbols(self) -> set[str]:
        return set(self.active_by_symbol) | set(self.commented_by_symbol)


def _extract_signature(rest: str | None, *, kind: str) -> str | None:
    if not rest:
        return None
    # Strip trailing C++ or C comments.
    cleaned = rest.split("//", 1)[0].split("/*", 1)[0].strip()
    if cleaned.endswith(")"):
        cleaned = cleaned[:-1].strip()
    if not cleaned:
        return None
    if kind != "func":
        return cleaned
    # First comma-separated token in rest is the signature (GO2/GOW2 have a 3rd arg).
    first_arg = cleaned.split(",", 1)[0].strip()
    return first_arg or None


def _has_signature_payload(rest: str | None) -> bool:
    if not rest:
        return False
    # Strip trailing C++ comment if present outside quotes.
    cleaned = rest.split("//", 1)[0].strip()
    if cleaned.endswith(")"):
        cleaned = cleaned[:-1].strip()
    return bool(cleaned)


def _format_cond_stack(stack: list[tuple[str, str]]) -> str | None:
    if not stack:
        return None
    # Ignore the standard top-of-file macro guard: #if !(defined(GO) && ...)
    relevant = [
        expr for _kind, expr in stack if not ("defined(GO)" in expr and "defined(DATA)" in expr)
    ]
    if not relevant:
        return None
    return " && ".join(relevant)


def parse_private_header_text(text: str, path: str = "<memory>") -> PrivateHeader:
    """Parse active and commented GO*/DATA* entries from private header text."""
    entries: list[HeaderEntry] = []
    active_by_symbol: dict[str, list[HeaderEntry]] = {}
    commented_by_symbol: dict[str, list[HeaderEntry]] = {}
    custom_structs: set[str] = set()
    cond_stack: list[tuple[str, str]] = []  # (orig_expr, current_branch_expr)

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        m_struct = _CUSTOM_STRUCT_RE.match(raw_line)
        if m_struct:
            custom_structs.add(m_struct.group(1))
            continue

        m_if = _IF_RE.match(raw_line)
        if m_if:
            kind_if = m_if.group("kind")
            expr = m_if.group("expr").split("//", 1)[0].split("/*", 1)[0].strip()
            if kind_if == "ifdef":
                branch = f"defined({expr})"
            elif kind_if == "ifndef":
                branch = f"!defined({expr})"
            else:
                branch = expr
            cond_stack.append((branch, branch))
            continue

        m_elif = _ELIF_RE.match(raw_line)
        if m_elif and cond_stack:
            expr = m_elif.group("expr").split("//", 1)[0].split("/*", 1)[0].strip()
            orig_expr, _ = cond_stack[-1]
            cond_stack[-1] = (orig_expr, expr)
            continue

        if _ELSE_RE.match(raw_line) and cond_stack:
            orig_expr, _ = cond_stack[-1]
            neg = orig_expr[1:] if orig_expr.startswith("!") else f"!({orig_expr})"
            cond_stack[-1] = (orig_expr, neg)
            continue

        if _ENDIF_RE.match(raw_line) and cond_stack:
            cond_stack.pop()
            continue

        match = _MACRO_RE.match(raw_line)
        if not match:
            continue
        macro = match.group("macro")
        if macro not in FUNCTION_MACROS and macro not in DATA_MACROS:
            continue
        symbol = match.group("sym")
        is_commented = match.group("comment") is not None
        kind = "func" if macro in FUNCTION_MACROS else "data"
        rest = match.group("rest")
        entry = HeaderEntry(
            symbol=symbol,
            macro=macro,
            kind=kind,
            is_weak=macro in WEAK_MACROS,
            is_commented=is_commented,
            has_signature=_has_signature_payload(rest),
            line_number=lineno,
            raw_line=raw_line,
            signature=_extract_signature(rest, kind=kind),
            condition=_format_cond_stack(cond_stack),
        )
        entries.append(entry)
        target_map = commented_by_symbol if is_commented else active_by_symbol
        target_map.setdefault(symbol, []).append(entry)

    return PrivateHeader(
        path=path,
        entries=entries,
        active_by_symbol=active_by_symbol,
        commented_by_symbol=commented_by_symbol,
        custom_struct_letters=frozenset(custom_structs),
    )


def parse_private_header(path: str | Path) -> PrivateHeader:
    """Parse a Box64 wrapped*_private.h file from disk."""
    header_path = Path(path)
    text = header_path.read_text(encoding="utf-8", errors="replace")
    return parse_private_header_text(text, path=str(header_path))


def lint_private_header(
    header: PrivateHeader,
    *,
    is_32bit: bool | None = None,
) -> list[LintFinding]:
    """Static linter for Box64 wrapped*_private.h headers.

    Detects:
      - Missing signatures on active GO* function macros
      - Invalid calling-convention or signature type letters (respecting //%S structs)
      - GOS/GOWS/GOSM/GOWSM hidden-sret pointer arity hazards (e.g. pEEpBp_ vs pEEppBp_)
      - Branch-masked #ifdef symbols (active in one branch, commented out in sibling branch)
      - Duplicate active entries for the same symbol in the exact same preprocessor branch
    """
    if is_32bit is None:
        is_32bit = "wrapped32" in Path(header.path).as_posix()

    valid_types = (BOX32_SIG_TYPES if is_32bit else BOX64_SIG_TYPES) | header.custom_struct_letters
    valid_convs = BOX32_CALL_CONVS if is_32bit else BOX64_CALL_CONVS

    findings: list[LintFinding] = []

    for sym, active_list in sorted(header.active_by_symbol.items()):
        seen_conds: dict[str | None, int] = {}
        for entry in active_list:
            if entry.condition in seen_conds:
                findings.append(
                    LintFinding(
                        code="duplicate_active_same_branch",
                        severity="warning",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        signature=entry.signature,
                        condition=entry.condition,
                        message=(
                            f"Duplicate active {entry.macro}({sym}) in same preprocessor branch "
                            f"(first seen at line {seen_conds[entry.condition]})."
                        ),
                    )
                )
            else:
                seen_conds[entry.condition] = entry.line_number

            if entry.kind != "func":
                continue

            sig = entry.signature
            if not sig:
                findings.append(
                    LintFinding(
                        code="empty_signature",
                        severity="error",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        condition=entry.condition,
                        message=f"Active {entry.macro}({sym}) has an empty wrapper signature.",
                    )
                )
                continue

            if len(sig) < 2:
                findings.append(
                    LintFinding(
                        code="short_signature",
                        severity="error",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        signature=sig,
                        condition=entry.condition,
                        message=f"Signature {sig!r} is shorter than 2 characters (ret + calling conv).",
                    )
                )
                continue

            ret_ch, cc_ch, args_str = sig[0], sig[1], sig[2:]
            if cc_ch not in valid_convs:
                findings.append(
                    LintFinding(
                        code="invalid_calling_convention",
                        severity="error",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        signature=sig,
                        condition=entry.condition,
                        message=(
                            f"Invalid calling-convention letter {cc_ch!r} in {sig!r} "
                            f"(expected one of {sorted(valid_convs)} for {'32' if is_32bit else '64'}-bit)."
                        ),
                    )
                )

            bad_letters = sorted({ch for ch in (ret_ch + args_str) if ch not in valid_types})
            if bad_letters:
                findings.append(
                    LintFinding(
                        code="unknown_type_letter",
                        severity="warning",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        signature=sig,
                        condition=entry.condition,
                        message=(
                            f"Unknown signature type letter(s) {bad_letters} in {sig!r} "
                            f"for {'32' if is_32bit else '64'}-bit wrapper."
                        ),
                    )
                )

            # Check GOS/GOWS/GOSM/GOWSM hidden sret pointer conventions.
            if entry.macro in SRET_MACROS and ret_ch == "p":
                # Strip leading emu marker 'E' (my32_ wrappers pass x64emu_t* before sret).
                eff_args = args_str[1:] if args_str.startswith("E") else args_str
                if not eff_args or eff_args[0] != "p":
                    findings.append(
                        LintFinding(
                            code="sret_missing_dest_ptr",
                            severity="error",
                            symbol=sym,
                            line_number=entry.line_number,
                            macro=entry.macro,
                            signature=sig,
                            condition=entry.condition,
                            message=(
                                f"{entry.macro}({sym}, {sig}) returns hidden sret pointer ('p') "
                                f"but first argument after emu is not 'p'."
                            ),
                        )
                    )
                elif is_32bit and ("Bp_" in eff_args or "bp_" in eff_args):
                    # Functions like strtold(sret, const char* nptr, char** endptr) need at least
                    # two pointer args before Bp_/bp_ (the hidden sret ptr + input pointer).
                    bp_idx = eff_args.find("Bp_")
                    if bp_idx == -1:
                        bp_idx = eff_args.find("bp_")
                    prefix_args = eff_args[:bp_idx]
                    ptr_count = sum(1 for ch in prefix_args if ch in ("p", "t", "h", "H"))
                    if ptr_count < 2:
                        findings.append(
                            LintFinding(
                                code="sret_endptr_arity_hazard",
                                severity="error",
                                symbol=sym,
                                line_number=entry.line_number,
                                macro=entry.macro,
                                signature=sig,
                                condition=entry.condition,
                                message=(
                                    f"{entry.macro}({sym}, {sig}) has hidden sret + endptr (Bp_/bp_) "
                                    f"with only {ptr_count} leading pointer arg(s) before endptr; "
                                    f"expected >= 2 (hidden sret + input pointer, e.g. pEEppBp_)."
                                ),
                            )
                        )

            # Flag raw GO/GOW passthroughs for page-size-sensitive memory syscalls (16K/64K page hazard).
            hdr_name = Path(header.path).name.lower()
            is_alt_allocator = "tcmalloc" in hdr_name or "jemalloc" in hdr_name
            if (
                sym in PAGESIZE_SENSITIVE_FUNCS
                and entry.macro in RAW_PASSTHROUGH_MACROS
                and not is_alt_allocator
            ):
                findings.append(
                    LintFinding(
                        code="raw_pagesize_sensitive_wrapper",
                        severity="error",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        signature=sig,
                        condition=entry.condition,
                        message=(
                            f"Raw {entry.macro}({sym}, {sig}) bypasses Box64's 4K-on-16K/64K sub-page "
                            f"emulation (causes EINVAL on 4K-aligned addresses or wipes adjacent guest "
                            f"sub-pages on MADV_DONTNEED); route via GOM/GO2 to my_{sym} instead."
                        ),
                    )
                )

            # Flag raw GO/GOW passthroughs for v*printf/v*scanf passing raw 'p' instead of 'A' (va_list).
            if (
                entry.macro in RAW_PASSTHROUGH_MACROS
                and _VALIST_PRINTF_RE.search(sym)
                and "err" not in sym.lower()
                and args_str.endswith("p")
                and not any(tok in args_str for tok in ("A", "a", "V"))
            ):
                findings.append(
                    LintFinding(
                        code="raw_valist_printf_wrapper",
                        severity="error",
                        symbol=sym,
                        line_number=entry.line_number,
                        macro=entry.macro,
                        signature=sig,
                        condition=entry.condition,
                        message=(
                            f"Raw {entry.macro}({sym}, {sig}) passes trailing 'p' instead of 'A' "
                            f"(va_list conversion); host v*printf/v*scanf will dereference an "
                            f"unconverted guest va_list."
                        ),
                    )
                )

            # Flag Box32 timerfd_*/timer_* entries encoding struct itimerspec as 2-word timespec (rLL_/BLL_).
            if is_32bit and sym.startswith(("timerfd_", "timer_")):
                short_tok = next((tok for tok in _ITIMERSPEC_SHORT_TOKENS if tok in args_str), None)
                if short_tok is not None:
                    findings.append(
                        LintFinding(
                            code="box32_itimerspec_size_hazard",
                            severity="error",
                            symbol=sym,
                            line_number=entry.line_number,
                            macro=entry.macro,
                            signature=sig,
                            condition=entry.condition,
                            message=(
                                f"{entry.macro}({sym}, {sig}) uses 2-word struct token {short_tok!r} "
                                f"for struct itimerspec (expected 4-word {short_tok.replace('LL', 'LLLL')!r})."
                            ),
                        )
                    )

        # Flag symbols active in one #ifdef branch but commented out in another branch.
        commented_list = header.commented_by_symbol.get(sym, [])
        if commented_list:
            active_conds = {e.condition for e in active_list}
            for c_entry in commented_list:
                if c_entry.condition != None and c_entry.condition not in active_conds:
                    findings.append(
                        LintFinding(
                            code="ifdef_branch_partial_coverage",
                            severity="warning",
                            symbol=sym,
                            line_number=c_entry.line_number,
                            macro=c_entry.macro,
                            signature=c_entry.signature,
                            condition=c_entry.condition,
                            message=(
                                f"Symbol {sym} is active under {sorted(c or '<unconditional>' for c in active_conds)} "
                                f"but commented out under {c_entry.condition!r}."
                            ),
                        )
                    )

    findings.sort(key=lambda f: (f.line_number, f.symbol, f.code))
    return findings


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
