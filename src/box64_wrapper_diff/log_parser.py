# SPDX-License-Identifier: MIT
"""Parse Box64 stderr/logs for missing symbols and resolve host .so + wrapped*_private.h."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess

from .differ import DiffResult, diff_symbols
from .elf_parser import ElfError, ElfSymbol, parse_elf_symbols
from .private_header import parse_private_header

_RE_NATIVE_WRAPPED = re.compile(r"Using native\(wrapped\)\s+(\S+)")
_RE_EMULATED_LIB = re.compile(r"Using emulated\s+(\S+)")
_RE_CANNOT_DLOPEN = re.compile(r'Cannot dlopen\("([^"]+)"')
_RE_ERR_NEEDED_LIB = re.compile(r"Error loading needed lib\s+(\S+)")

# PltResolver (64-bit and 32-bit)
_RE_PLT64 = re.compile(
    r"Error:\s*PltResolver:\s*Symbol\s+(?:(?:Local|Weak)\s+)?(?P<sym>[^\s(]+)"
    r"\((?:opt)?ver\s+\d+:\s*(?P<full>[^)]+)\)\s+not found,\s+cannot apply\s+(?P<reloc>\S+)"
    r"(?:\s+\S+)?\s+in\s+(?P<requester>\S+)"
)
_RE_PLT32 = re.compile(
    r"Error:\s*PltResolver32:\s*Symbol\s+(?P<sym>[^\s(]+)"
    r"\(ver\s+\d+:\s*(?P<full>[^)]+)\)\s+not found,\s+cannot apply\s+(?P<reloc>\S+)"
    r"(?:.*?\s+in\s+(?P<requester>\S+))?"
)
# General relocation symbol errors (R_X86_64_* / R_386_*)
_RE_SYM_RELOC = re.compile(
    r"(?P<sev>Error|Warning):\s*(?:(?:Global|Weak)\s+)?Symbol\s+(?:sym=)?(?P<sym>[^\s(]+)"
    r"(?:\((?P<paren>[^)]*)\))?\s+not found,\s+cannot apply\s+(?:REL\s+)?(?P<reloc>\S+)"
    r"(?:.*?\s+in\s+(?P<requester>\S+))?"
)
# dlsym missing symbol
_RE_DLSYM = re.compile(
    r'Symbol\s+"(?P<sym>[^"]+)"\s+not found in\s+0x[0-9a-fA-F]+(?:\((?P<lib>[^)]+)\))?'
)
# library.c wrapped lookup warning
_RE_LIB_WARN = re.compile(
    r"Warning,\s+(?P<kind>function|data)\s+(?P<sym>\S+)\s+not found(?:\s+in lib\s+(?P<lib>\S+))?"
)

_RE_SONAME_DECL = re.compile(r'const\s+char\s*\*\s*\w+Name\s*=\s*"([^"]+)"')
_RE_ALTNAME_DECL = re.compile(r'#\s*define\s+ALTNAME\d*\s+"([^"]+)"')


@dataclass(frozen=True)
class MissingSymbolEvent:
    """Single missing-symbol occurrence parsed from a Box64 log."""

    symbol: str
    version: str | None = None
    severity: str = "Error"
    reloc: str | None = None
    requester: str | None = None
    hint_lib: str | None = None
    raw_line: str = ""

    @property
    def lookup_key(self) -> str:
        return f"{self.symbol}@{self.version}" if self.version else self.symbol

    def to_dict(self) -> dict[str, object]:
        return {
            "symbol": self.symbol,
            "version": self.version,
            "severity": self.severity,
            "reloc": self.reloc,
            "requester": self.requester,
            "hint_lib": self.hint_lib,
            "raw_line": self.raw_line,
        }


@dataclass(frozen=True)
class ParsedBox64Log:
    """Structured symbol and library events extracted from Box64 stderr output."""

    is_32bit: bool
    native_wrapped_libs: list[str]
    emulated_libs: list[str]
    dlopen_failures: list[str]
    missing_symbols: list[MissingSymbolEvent]

    def to_dict(self) -> dict[str, object]:
        return {
            "is_32bit": self.is_32bit,
            "native_wrapped_libs": self.native_wrapped_libs,
            "emulated_libs": self.emulated_libs,
            "dlopen_failures": self.dlopen_failures,
            "missing_symbols": [e.to_dict() for e in self.missing_symbols],
        }


@dataclass(frozen=True)
class ResolvedSymbolMatch:
    """A missing symbol from the log correlated against a host .so and Box64 _private.h."""

    event: MissingSymbolEvent
    library_name: str
    so_path: str
    private_header: str
    status: str  # "missing", "commented_only", "wrapped", "kind_mismatch"
    elf_symbol: ElfSymbol | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "symbol": self.event.symbol,
            "version": self.event.version,
            "severity": self.event.severity,
            "library_name": self.library_name,
            "so_path": self.so_path,
            "private_header": self.private_header,
            "status": self.status,
            "elf_symbol": self.elf_symbol.to_dict() if self.elf_symbol else None,
        }


@dataclass(frozen=True)
class LogTriageResult:
    """End-to-end result of parsing a Box64 log and diffing referenced libraries."""

    parsed_log: ParsedBox64Log
    resolved_matches: list[ResolvedSymbolMatch] = field(default_factory=list)
    unresolved_symbols: list[MissingSymbolEvent] = field(default_factory=list)
    library_diffs: dict[str, DiffResult] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "log": self.parsed_log.to_dict(),
            "resolved_matches": [m.to_dict() for m in self.resolved_matches],
            "unresolved_symbols": [e.to_dict() for e in self.unresolved_symbols],
            "library_diffs": {
                lib: diff.to_dict() for lib, diff in self.library_diffs.items()
            },
        }


def parse_box64_log(text: str) -> ParsedBox64Log:
    """Extract wrapped libs, dlopen errors, and missing symbols from Box64 logs."""
    native_libs: list[str] = []
    emulated_libs: list[str] = []
    dlopen_failures: list[str] = []
    missing_events: list[MissingSymbolEvent] = []
    seen_sym_keys: set[tuple[str, str | None, str | None]] = set()
    is_32bit = False

    def _add_unique(target: list[str], value: str) -> None:
        if value and value not in target:
            target.append(value)

    def _add_event(event: MissingSymbolEvent) -> None:
        sig = (event.symbol, event.version, event.hint_lib)
        if sig not in seen_sym_keys:
            seen_sym_keys.add(sig)
            missing_events.append(event)

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue

        if m := _RE_NATIVE_WRAPPED.search(line):
            _add_unique(native_libs, m.group(1))
            continue
        if m := _RE_EMULATED_LIB.search(line):
            _add_unique(emulated_libs, m.group(1))
            continue
        if m := _RE_CANNOT_DLOPEN.search(line):
            _add_unique(dlopen_failures, m.group(1))
            continue
        if m := _RE_ERR_NEEDED_LIB.search(line):
            _add_unique(dlopen_failures, m.group(1))
            continue

        if m := _RE_PLT64.search(line):
            full = m.group("full")
            sym = m.group("sym")
            ver = full.split("@", 1)[1] if "@" in full else None
            _add_event(
                MissingSymbolEvent(
                    symbol=sym,
                    version=ver,
                    severity="Error",
                    reloc=m.group("reloc"),
                    requester=m.group("requester"),
                    raw_line=line,
                )
            )
            continue

        if m := _RE_PLT32.search(line):
            is_32bit = True
            full = m.group("full")
            sym = m.group("sym")
            ver = full.split("@", 1)[1] if "@" in full else None
            _add_event(
                MissingSymbolEvent(
                    symbol=sym,
                    version=ver,
                    severity="Error",
                    reloc=m.group("reloc"),
                    requester=m.group("requester"),
                    raw_line=line,
                )
            )
            continue

        if m := _RE_SYM_RELOC.search(line):
            reloc = m.group("reloc")
            if reloc.startswith("R_386_"):
                is_32bit = True
            sym = m.group("sym")
            ver = None
            paren = m.group("paren") or ""
            if "@" in paren:
                ver = paren.split("@", 1)[1].split("/", 1)[0].strip() or None
            elif " / " in line:
                tail_ver = line.rsplit(" / ", 1)[1].rstrip(")").strip()
                if tail_ver and tail_ver != "(none)":
                    ver = tail_ver
            _add_event(
                MissingSymbolEvent(
                    symbol=sym,
                    version=ver,
                    severity=m.group("sev"),
                    reloc=reloc,
                    requester=m.group("requester"),
                    raw_line=line,
                )
            )
            continue

        if m := _RE_DLSYM.search(line):
            raw_sym = m.group("sym")
            if "@" in raw_sym:
                sym, ver = raw_sym.split("@", 1)
            else:
                sym, ver = raw_sym, None
            _add_event(
                MissingSymbolEvent(
                    symbol=sym,
                    version=ver,
                    severity="Error",
                    hint_lib=m.group("lib"),
                    raw_line=line,
                )
            )
            continue

        if m := _RE_LIB_WARN.search(line):
            _add_event(
                MissingSymbolEvent(
                    symbol=m.group("sym"),
                    severity="Warning",
                    hint_lib=m.group("lib"),
                    raw_line=line,
                )
            )
            continue

    return ParsedBox64Log(
        is_32bit=is_32bit,
        native_wrapped_libs=native_libs,
        emulated_libs=emulated_libs,
        dlopen_failures=dlopen_failures,
        missing_symbols=missing_events,
    )


def build_soname_to_private_header_map(
    box64_repo: str | Path, *, is_32bit: bool = False
) -> dict[str, Path]:
    """Map library SONAMEs/ALTNAMEs to their Box64 wrapped*_private.h files."""
    wrapped_dir = Path(box64_repo) / "src" / ("wrapped32" if is_32bit else "wrapped")
    mapping: dict[str, Path] = {}
    if not wrapped_dir.is_dir():
        return mapping

    for c_file in sorted(wrapped_dir.glob("wrapped*.c")):
        priv = wrapped_dir / f"{c_file.stem}_private.h"
        if not priv.exists():
            continue
        try:
            head = c_file.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            continue
        names = _RE_SONAME_DECL.findall(head) + _RE_ALTNAME_DECL.findall(head)
        for name in names:
            mapping.setdefault(name, priv)
            base = os.path.basename(name)
            mapping.setdefault(base, priv)
    return mapping


def _load_ldconfig_cache(*, is_32bit: bool = False) -> dict[str, Path]:
    cache: dict[str, Path] = {}
    try:
        out = subprocess.check_output(["ldconfig", "-p"], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return cache

    for line in out.splitlines():
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        soname = left.strip().split()[0]
        left_lower = left.lower()
        is_64_entry = any(
            marker in left_lower
            for marker in ("64", "x86-64", "aarch64", "risc-v", "riscv", "loongarch", "ppc64", "powerpc64")
        )
        if is_32bit and is_64_entry:
            continue
        if not is_32bit and not is_64_entry:
            continue
        path = Path(right.strip())
        if path.exists():
            cache.setdefault(soname, path)
    return cache


def resolve_host_so(
    soname: str,
    *,
    is_32bit: bool = False,
    search_dirs: list[str | Path] | None = None,
    ldconfig_cache: dict[str, Path] | None = None,
) -> Path | None:
    """Resolve a shared library name or path to an existing ELF file on disk."""
    direct = Path(soname)
    if direct.is_file():
        return direct

    base = os.path.basename(soname)
    for d in search_dirs or []:
        cand = Path(d) / base
        if cand.is_file():
            return cand

    if ldconfig_cache is None:
        ldconfig_cache = _load_ldconfig_cache(is_32bit=is_32bit)
    if base in ldconfig_cache:
        return ldconfig_cache[base]

    default_dirs = (
        ["/lib/i386-linux-gnu", "/usr/lib/i386-linux-gnu", "/lib32", "/usr/lib32"]
        if is_32bit
        else [
            "/lib/x86_64-linux-gnu",
            "/usr/lib/x86_64-linux-gnu",
            "/lib/aarch64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/lib/riscv64-linux-gnu",
            "/usr/lib/riscv64-linux-gnu",
            "/usr/riscv64-linux-gnu/lib",
            "/lib/loongarch64-linux-gnu",
            "/usr/lib/loongarch64-linux-gnu",
            "/usr/loongarch64-linux-gnu/lib",
            "/lib/powerpc64le-linux-gnu",
            "/usr/lib/powerpc64le-linux-gnu",
            "/lib64",
            "/usr/lib64",
            "/lib",
            "/usr/lib",
        ]
    )
    for d in default_dirs:
        cand = Path(d) / base
        if cand.is_file():
            return cand
    return None


def triage_log(
    log_text: str,
    box64_repo: str | Path,
    *,
    bits: int | None = None,
    so_search_dirs: list[str | Path] | None = None,
    extra_libs: list[str] | None = None,
    include_versions: bool = False,
) -> LogTriageResult:
    """Parse a Box64 crash/stderr log and diff all relevant wrapped libraries."""
    parsed = parse_box64_log(log_text)
    is_32bit = (bits == 32) if bits in (32, 64) else parsed.is_32bit

    soname_map = build_soname_to_private_header_map(box64_repo, is_32bit=is_32bit)
    ld_cache = _load_ldconfig_cache(is_32bit=is_32bit)

    candidate_libs: list[str] = []
    for lib in list(extra_libs or []) + parsed.native_wrapped_libs:
        if lib not in candidate_libs:
            candidate_libs.append(lib)
    for ev in parsed.missing_symbols:
        if ev.hint_lib and ev.hint_lib not in candidate_libs:
            candidate_libs.append(ev.hint_lib)

    # Parse candidate libraries that exist on host and map to a Box64 _private.h
    lib_diffs: dict[str, DiffResult] = {}
    lib_elf_index: dict[str, tuple[Path, Path, dict[str, ElfSymbol], DiffResult]] = {}

    for lib in candidate_libs:
        base = os.path.basename(lib)
        priv_h = soname_map.get(lib) or soname_map.get(base)
        so_path = resolve_host_so(
            lib, is_32bit=is_32bit, search_dirs=so_search_dirs, ldconfig_cache=ld_cache
        )
        if not priv_h or not so_path:
            continue
        try:
            elf_info = parse_elf_symbols(so_path, include_versions=True)
            header = parse_private_header(priv_h)
            diff_res = diff_symbols(
                parse_elf_symbols(so_path, include_versions=include_versions),
                header,
            )
        except (ElfError, OSError):
            continue

        by_key = {s.key: s for s in elf_info.symbols}
        # Also index by bare name for versioned lookups
        for s in elf_info.symbols:
            by_key.setdefault(s.name, s)
        lib_elf_index[base] = (so_path, priv_h, by_key, diff_res)

    resolved: list[ResolvedSymbolMatch] = []
    unresolved: list[MissingSymbolEvent] = []

    for ev in parsed.missing_symbols:
        matched_any = False
        ordered_libs = list(lib_elf_index.keys())
        if ev.hint_lib and os.path.basename(ev.hint_lib) in lib_elf_index:
            hb = os.path.basename(ev.hint_lib)
            ordered_libs = [hb] + [k for k in ordered_libs if k != hb]

        for lib_base in ordered_libs:
            so_path, priv_h, by_key, diff_res = lib_elf_index[lib_base]
            elf_sym = by_key.get(ev.lookup_key) or by_key.get(ev.symbol)
            if elf_sym is None:
                continue

            lib_diffs[lib_base] = diff_res
            hdr = diff_res.header
            if ev.lookup_key in hdr.active_by_symbol or ev.symbol in hdr.active_by_symbol:
                has_kind_mismatch = any(
                    m.symbol in (ev.lookup_key, ev.symbol) for m in diff_res.kind_mismatches
                )
                status = "kind_mismatch" if has_kind_mismatch else "wrapped"
            elif (
                ev.lookup_key in hdr.commented_by_symbol
                or ev.symbol in hdr.commented_by_symbol
            ):
                status = "commented_only"
            else:
                status = "missing"

            resolved.append(
                ResolvedSymbolMatch(
                    event=ev,
                    library_name=lib_base,
                    so_path=str(so_path),
                    private_header=str(priv_h),
                    status=status,
                    elf_symbol=elf_sym,
                )
            )
            matched_any = True
            break

        if not matched_any:
            unresolved.append(ev)

    return LogTriageResult(
        parsed_log=parsed,
        resolved_matches=resolved,
        unresolved_symbols=unresolved,
        library_diffs=lib_diffs,
    )
