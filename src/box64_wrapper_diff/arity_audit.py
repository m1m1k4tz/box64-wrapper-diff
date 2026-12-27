# SPDX-License-Identifier: MIT
"""Static arity auditor cross-checking Box64 wrapped*_private.h signatures against my_*/my32_* C definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

# Active (non-commented) wrapper macro entries with a signature
_RE_ACTIVE_MACRO = re.compile(
    r"^\s*(?P<macro>GOM|GOWM|GOS|GOWS|GOSM|GO2|GOW2|GOD|GOWD)\(\s*"
    r"(?P<sym>[A-Za-z0-9_@.$]+)\s*,\s*(?P<sig>[A-Za-z0-9_]+)"
    r"(?:\s*,\s*(?P<target>[A-Za-z0-9_]+))?\s*\)"
)

# C function definitions for my_* / my32_* / ALTMY (e.g. my32_2_, myx32_, my3_) wrappers
_RE_MY_FUNC_DEF = re.compile(
    r"\bEXPORT\s+[^;{}()\n]*?\b(?P<name>my[A-Za-z0-9_]*_[A-Za-z0-9_]+)\s*\(",
    re.MULTILINE,
)

# Per-library alternate wrapper prefix (#define ALTMY my32_2_)
_RE_ALTMY = re.compile(r"^\s*#\s*define\s+ALTMY\s+(?P<prefix>[A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)

# Custom struct return type declarations (//%S J SDL2_GUID_t uuuu)
_RE_CUSTOM_STRUCT = re.compile(r"^\s*//%S\s+([A-Za-z])\s+")


@dataclass(frozen=True)
class CFunctionArity:
    name: str
    file: str
    line: int
    param_count: int
    is_variadic: bool
    raw_params: str


@dataclass(frozen=True)
class ArityMismatch:
    header_file: str
    header_line: int
    macro: str
    symbol: str
    target_func: str
    signature: str
    sig_arity: int
    c_file: str
    c_line: int
    c_arity: int
    c_is_variadic: bool
    raw_params: str
    severity: str = "critical"  # "critical" | "warning"
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "header_file": self.header_file,
            "header_line": self.header_line,
            "macro": self.macro,
            "symbol": self.symbol,
            "target_func": self.target_func,
            "signature": self.signature,
            "sig_arity": self.sig_arity,
            "c_file": self.c_file,
            "c_line": self.c_line,
            "c_arity": self.c_arity,
            "c_is_variadic": self.c_is_variadic,
            "raw_params": self.raw_params,
            "severity": self.severity,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ArityAuditResult:
    box64_repo: str
    bits: int
    checked_count: int
    skipped_variadic: int
    unresolved_targets: int
    mismatches: list[ArityMismatch] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "box64_repo": self.box64_repo,
            "bits": self.bits,
            "checked_count": self.checked_count,
            "skipped_variadic": self.skipped_variadic,
            "unresolved_targets": self.unresolved_targets,
            "mismatch_count": len(self.mismatches),
            "critical_count": sum(1 for m in self.mismatches if m.severity == "critical"),
            "mismatches": [m.to_dict() for m in self.mismatches],
        }


def count_signature_params(
    sig: str,
    *,
    custom_structs: set[str] | frozenset[str] = frozenset(),
) -> tuple[int, bool, bool]:
    """Count C parameter count expected by a Box64 wrapper signature string.

    Returns (param_count, is_variadic, passes_emu_first).
    Format: <ret_char><F|E><arg_tokens...>
    - Return type `z` (or a Box32 `//%S` custom struct return letter) adds 1 implicit sret pointer parameter.
    - Struct/pointer-out tokens `b..._`, `B..._`, `r..._`, `R..._` count as 1 pointer parameter.
    """
    if len(sig) < 2:
        return (0, False, False)
    count = 1 if (sig[0] == "z" or sig[0] in custom_structs) else 0
    idx = 2  # skip return type + calling convention ('F' or 'E')
    passes_emu = idx < len(sig) and sig[idx] == "E"
    is_variadic = False
    n = len(sig)
    while idx < n:
        ch = sig[idx]
        if ch == "v":
            idx += 1
            continue
        if ch in ("V", "N", "M"):
            is_variadic = True
            idx += 1
            continue
        if ch in ("b", "B", "r", "R"):
            end = sig.find("_", idx + 1)
            idx = n if end == -1 else end + 1
            count += 1
            continue
        if ch == "_":
            idx += 1
            continue
        count += 1
        idx += 1
    return (count, is_variadic, passes_emu)


def _strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def _count_c_params(raw_params: str) -> tuple[int, bool]:
    cleaned = _strip_c_comments(raw_params).strip()
    if not cleaned or cleaned == "void":
        return (0, False)
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in cleaned:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    parts = [p for p in parts if p]
    if not parts:
        return (0, False)
    if parts[-1] == "...":
        return (len(parts) - 1, True)
    return (len(parts), False)


def _strip_if0_blocks(text: str) -> str:
    """Replace lines inside `#if 0 ... #endif` blocks with blank lines, preserving line numbers."""
    out: list[str] = []
    depth = 0
    if0_depth: int | None = None
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if re.match(r"#\s*if\b", stripped):
            depth += 1
            if if0_depth is None and re.match(r"#\s*if\s+0\b", stripped):
                if0_depth = depth
                out.append("\n")
                continue
        elif re.match(r"#\s*(?:else|elif)\b", stripped):
            if if0_depth is not None and depth == if0_depth:
                if0_depth = None
        elif re.match(r"#\s*endif\b", stripped):
            if if0_depth is not None and depth == if0_depth:
                if0_depth = None
                depth = max(0, depth - 1)
                out.append("\n")
                continue
            depth = max(0, depth - 1)
        out.append("\n" if if0_depth is not None else line)
    return "".join(out)


def index_my_functions_by_file(
    wrapped_dir: Path,
) -> tuple[dict[str, dict[str, CFunctionArity]], dict[str, CFunctionArity], dict[str, str]]:
    """Scan all wrapped*.c files in wrapped_dir for EXPORT my*_* definitions and ALTMY prefixes."""
    by_file: dict[str, dict[str, CFunctionArity]] = {}
    global_map: dict[str, CFunctionArity] = {}
    altmy_by_file: dict[str, str] = {}
    for c_file in sorted(wrapped_dir.glob("*.c")):
        file_map: dict[str, CFunctionArity] = {}
        text = _strip_if0_blocks(c_file.read_text(encoding="utf-8", errors="replace"))
        m_alt = _RE_ALTMY.search(text)
        if m_alt:
            altmy_by_file[c_file.stem] = m_alt.group("prefix")
        for m in _RE_MY_FUNC_DEF.finditer(text):
            name = m.group("name")
            open_idx = m.end() - 1
            depth = 0
            close_idx = -1
            for i in range(open_idx, min(len(text), open_idx + 2000)):
                c = text[i]
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        close_idx = i
                        break
            if close_idx == -1:
                continue
            after = _strip_c_comments(text[close_idx + 1 : close_idx + 80]).lstrip()
            if not after.startswith("{"):
                continue
            raw_params = text[open_idx + 1 : close_idx]
            param_count, is_var = _count_c_params(raw_params)
            line_no = text.count("\n", 0, m.start()) + 1
            entry = CFunctionArity(
                name=name,
                file=str(c_file),
                line=line_no,
                param_count=param_count,
                is_variadic=is_var,
                raw_params=" ".join(_strip_c_comments(raw_params).split())[:160],
            )
            file_map[name] = entry
            global_map[name] = entry
        by_file[c_file.stem] = file_map
    return by_file, global_map, altmy_by_file


def index_my_functions(wrapped_dir: Path) -> dict[str, CFunctionArity]:
    """Scan all wrapped*.c files in wrapped_dir and return a flat name -> CFunctionArity map."""
    _, global_map, _ = index_my_functions_by_file(wrapped_dir)
    return global_map


def audit_wrapper_arity(
    box64_repo: str | Path,
    *,
    bits: int = 32,
    header_filter: str | None = None,
) -> ArityAuditResult:
    """Cross-check wrapped*_private.h macro signature arities against my_*/my32_* C definitions."""
    repo = Path(box64_repo).resolve()
    wrapped_dir = repo / "src" / ("wrapped32" if bits == 32 else "wrapped")
    prefix = "my32_" if bits == 32 else "my_"
    by_file, global_funcs, altmy_by_file = index_my_functions_by_file(wrapped_dir)

    checked = 0
    skipped_variadic = 0
    unresolved = 0
    mismatches: list[ArityMismatch] = []

    headers = sorted(wrapped_dir.glob("wrapped*_private.h"))
    if header_filter:
        headers = [h for h in headers if header_filter in h.name]

    for hdr in headers:
        stem = hdr.name.removesuffix("_private.h")
        local_funcs = by_file.get(stem, {})
        file_prefix = altmy_by_file.get(stem, prefix)
        hdr_lines = hdr.read_text(encoding="utf-8", errors="replace").splitlines()
        custom_structs: set[str] = set()
        if bits == 32:
            for raw_line in hdr_lines:
                ms = _RE_CUSTOM_STRUCT.match(raw_line)
                if ms:
                    custom_structs.add(ms.group(1))
        for line_no, raw_line in enumerate(hdr_lines, start=1):
            m = _RE_ACTIVE_MACRO.match(raw_line)
            if not m:
                continue
            macro = m.group("macro")
            sym = m.group("sym")
            sig = m.group("sig")
            target = m.group("target")

            if macro in ("GOM", "GOWM", "GOS", "GOWS", "GOSM"):
                target_func = f"{file_prefix}{sym}"
            elif target and (target.startswith(prefix) or target.startswith(file_prefix)):
                target_func = target
            else:
                continue

            cfunc = local_funcs.get(target_func) or global_funcs.get(target_func)
            if cfunc is None and file_prefix != prefix and macro in ("GOM", "GOWM", "GOS", "GOWS", "GOSM"):
                # Fall back to default prefix only if defined in the same library's .c file
                fallback_name = f"{prefix}{sym}"
                cfunc = local_funcs.get(fallback_name)
                if cfunc is not None:
                    target_func = fallback_name
            if cfunc is None:
                unresolved += 1
                continue

            sig_arity, sig_var, passes_emu = count_signature_params(
                sig, custom_structs=custom_structs if bits == 32 else frozenset()
            )
            first_param = cfunc.raw_params.split(",", 1)[0] if cfunc.raw_params else ""
            c_takes_emu = (
                "x64emu_t" in first_param
                or "x86emu_t" in first_param
                or bool(re.search(r"\*\s*emu\b", first_param))
            )
            emu_mismatch = passes_emu != c_takes_emu

            if sig_var or cfunc.is_variadic:
                skipped_variadic += 1
                if emu_mismatch:
                    mismatches.append(
                        ArityMismatch(
                            header_file=str(hdr),
                            header_line=line_no,
                            macro=macro,
                            symbol=sym,
                            target_func=target_func,
                            signature=sig,
                            sig_arity=sig_arity,
                            c_file=cfunc.file,
                            c_line=cfunc.line,
                            c_arity=cfunc.param_count,
                            c_is_variadic=cfunc.is_variadic,
                            raw_params=cfunc.raw_params,
                            severity="critical",
                            reason=(
                                f"Variadic x64emu_t* first-arg mismatch (sig passes_emu={passes_emu}, "
                                f"C wrapper takes_emu={c_takes_emu}); arguments are shifted by 1"
                            ),
                        )
                    )
                continue

            checked += 1

            if sig_arity != cfunc.param_count or emu_mismatch:
                if sig_arity < cfunc.param_count:
                    severity = "critical"
                    reason = (
                        f"Signature passes {sig_arity} arg(s) but {target_func} expects {cfunc.param_count} "
                        "(C wrapper reads uninitialized register/stack garbage)"
                    )
                elif emu_mismatch:
                    severity = "critical"
                    reason = (
                        f"x64emu_t* first-arg mismatch (sig passes_emu={passes_emu}, "
                        f"C wrapper takes_emu={c_takes_emu}); arguments are shifted by 1"
                    )
                else:
                    severity = "warning"
                    reason = (
                        f"Signature passes {sig_arity} arg(s) while {target_func} declares {cfunc.param_count} "
                        "(trailing guest arg(s) ignored)"
                    )
                mismatches.append(
                    ArityMismatch(
                        header_file=str(hdr),
                        header_line=line_no,
                        macro=macro,
                        symbol=sym,
                        target_func=target_func,
                        signature=sig,
                        sig_arity=sig_arity,
                        c_file=cfunc.file,
                        c_line=cfunc.line,
                        c_arity=cfunc.param_count,
                        c_is_variadic=cfunc.is_variadic,
                        raw_params=cfunc.raw_params,
                        severity=severity,
                        reason=reason,
                    )
                )

    return ArityAuditResult(
        box64_repo=str(repo),
        bits=bits,
        checked_count=checked,
        skipped_variadic=skipped_variadic,
        unresolved_targets=unresolved,
        mismatches=mismatches,
    )
