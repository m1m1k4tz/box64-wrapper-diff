# SPDX-License-Identifier: MIT
"""Symbol diffing engine comparing ELF .so exports against wrapped*_private.h."""

from __future__ import annotations

from dataclasses import dataclass
import re

from .elf_parser import ElfInfo, ElfSymbol
from .private_header import HeaderEntry, PrivateHeader


@dataclass(frozen=True)
class KindMismatch:
    """An exported symbol whose ELF kind (func vs data) disagrees with _private.h."""

    symbol: str
    elf_kind: str
    elf_type: str
    header_macro: str
    header_kind: str
    line_number: int

    def to_dict(self) -> dict[str, object]:
        return {
            "symbol": self.symbol,
            "elf_kind": self.elf_kind,
            "elf_type": self.elf_type,
            "header_macro": self.header_macro,
            "header_kind": self.header_kind,
            "line_number": self.line_number,
        }


@dataclass(frozen=True)
class BindingMismatch:
    """An exported symbol whose ELF weak/global binding disagrees with _private.h."""

    symbol: str
    elf_binding: str
    header_macro: str
    header_is_weak: bool
    line_number: int

    def to_dict(self) -> dict[str, object]:
        return {
            "symbol": self.symbol,
            "elf_binding": self.elf_binding,
            "header_macro": self.header_macro,
            "header_is_weak": self.header_is_weak,
            "line_number": self.line_number,
        }


@dataclass(frozen=True)
class DiffResult:
    """Complete diff between an ELF shared library and a wrapped*_private.h file."""

    elf_info: ElfInfo
    header: PrivateHeader
    exported_count: int
    wrapped: list[ElfSymbol]
    commented_only: list[ElfSymbol]
    missing: list[ElfSymbol]
    stale_active: list[HeaderEntry]
    stale_commented: list[HeaderEntry]
    kind_mismatches: list[KindMismatch]
    binding_mismatches: list[BindingMismatch]

    def to_dict(self) -> dict[str, object]:
        return {
            "elf": {
                "path": self.elf_info.path,
                "class": self.elf_info.elf_class,
                "endian": self.elf_info.endian,
                "machine": self.elf_info.machine,
                "soname": self.elf_info.soname,
            },
            "private_header": self.header.path,
            "summary": {
                "exported": self.exported_count,
                "wrapped": len(self.wrapped),
                "commented_only": len(self.commented_only),
                "missing": len(self.missing),
                "stale_active": len(self.stale_active),
                "stale_commented": len(self.stale_commented),
                "kind_mismatches": len(self.kind_mismatches),
                "binding_mismatches": len(self.binding_mismatches),
            },
            "missing": [sym.to_dict() for sym in self.missing],
            "commented_only": [sym.to_dict() for sym in self.commented_only],
            "stale_active": [
                {
                    "symbol": e.symbol,
                    "macro": e.macro,
                    "line_number": e.line_number,
                }
                for e in self.stale_active
            ],
            "stale_commented": [
                {
                    "symbol": e.symbol,
                    "macro": e.macro,
                    "line_number": e.line_number,
                }
                for e in self.stale_commented
            ],
            "kind_mismatches": [m.to_dict() for m in self.kind_mismatches],
            "binding_mismatches": [m.to_dict() for m in self.binding_mismatches],
        }


def diff_symbols(
    elf_info: ElfInfo,
    header: PrivateHeader,
    *,
    kinds: set[str] | None = None,
    include_regex: str | None = None,
    exclude_regex: str | None = None,
    exclude_version_regex: str | None = None,
) -> DiffResult:
    """Compare exported ELF symbols against a parsed Box64 wrapped*_private.h."""
    allowed_kinds = kinds if kinds is not None else {"func", "data"}
    inc_re = re.compile(include_regex) if include_regex else None
    exc_re = re.compile(exclude_regex) if exclude_regex else None
    exc_ver_re = re.compile(exclude_version_regex) if exclude_version_regex else None

    filtered_elf: list[ElfSymbol] = []
    for sym in elf_info.symbols:
        if sym.kind not in allowed_kinds:
            continue
        if inc_re and not inc_re.search(sym.key):
            continue
        if exc_re and exc_re.search(sym.key):
            continue
        if exc_ver_re and sym.version and exc_ver_re.search(sym.version):
            continue
        filtered_elf.append(sym)

    elf_keys = {sym.key for sym in filtered_elf}

    wrapped: list[ElfSymbol] = []
    commented_only: list[ElfSymbol] = []
    missing: list[ElfSymbol] = []
    kind_mismatches: list[KindMismatch] = []
    binding_mismatches: list[BindingMismatch] = []

    for sym in filtered_elf:
        active_entries = header.active_by_symbol.get(sym.key)
        commented_entries = header.commented_by_symbol.get(sym.key)

        if active_entries:
            wrapped.append(sym)
            # Check active entries for func/data kind or weak/global mismatches.
            for entry in active_entries:
                if entry.kind != sym.kind:
                    kind_mismatches.append(
                        KindMismatch(
                            symbol=sym.key,
                            elf_kind=sym.kind,
                            elf_type=sym.elf_type,
                            header_macro=entry.macro,
                            header_kind=entry.kind,
                            line_number=entry.line_number,
                        )
                    )
                elif entry.is_weak != sym.is_weak:
                    binding_mismatches.append(
                        BindingMismatch(
                            symbol=sym.key,
                            elf_binding=sym.binding,
                            header_macro=entry.macro,
                            header_is_weak=entry.is_weak,
                            line_number=entry.line_number,
                        )
                    )
        elif commented_entries:
            commented_only.append(sym)
        else:
            missing.append(sym)

    stale_active: list[HeaderEntry] = []
    for sym_key, entries in sorted(header.active_by_symbol.items()):
        if sym_key in elf_keys:
            continue
        if inc_re and not inc_re.search(sym_key):
            continue
        if exc_re and exc_re.search(sym_key):
            continue
        if entries[0].kind not in allowed_kinds:
            continue
        stale_active.append(entries[0])

    stale_commented: list[HeaderEntry] = []
    for sym_key, entries in sorted(header.commented_by_symbol.items()):
        if sym_key in elf_keys or sym_key in header.active_by_symbol:
            continue
        if inc_re and not inc_re.search(sym_key):
            continue
        if exc_re and exc_re.search(sym_key):
            continue
        if entries[0].kind not in allowed_kinds:
            continue
        stale_commented.append(entries[0])

    return DiffResult(
        elf_info=elf_info,
        header=header,
        exported_count=len(filtered_elf),
        wrapped=wrapped,
        commented_only=commented_only,
        missing=missing,
        stale_active=stale_active,
        stale_commented=stale_commented,
        kind_mismatches=kind_mismatches,
        binding_mismatches=binding_mismatches,
    )


@dataclass(frozen=True)
class ParityResult:
    """Parity diff comparing 64-bit src/wrapped/*_private.h against 32-bit src/wrapped32/*_private.h."""

    library: str
    header_64_path: str
    header_32_path: str
    active_64_count: int
    active_32_count: int
    shared_active_count: int
    missing_in_32: list[HeaderEntry]
    commented_only_in_32: list[HeaderEntry]
    only_in_32: list[HeaderEntry]

    def to_dict(self) -> dict[str, object]:
        def _entry_dict(e: HeaderEntry) -> dict[str, object]:
            out: dict[str, object] = {
                "symbol": e.symbol,
                "macro": e.macro,
                "kind": e.kind,
                "line_number": e.line_number,
            }
            if e.signature:
                out["signature"] = e.signature
            if e.condition:
                out["condition"] = e.condition
            return out

        return {
            "library": self.library,
            "header_64": self.header_64_path,
            "header_32": self.header_32_path,
            "summary": {
                "active_64": self.active_64_count,
                "active_32": self.active_32_count,
                "shared_active": self.shared_active_count,
                "missing_in_32": len(self.missing_in_32),
                "commented_only_in_32": len(self.commented_only_in_32),
                "only_in_32": len(self.only_in_32),
            },
            "missing_in_32": [_entry_dict(e) for e in self.missing_in_32],
            "commented_only_in_32": [_entry_dict(e) for e in self.commented_only_in_32],
            "only_in_32": [_entry_dict(e) for e in self.only_in_32],
        }


def diff_wrapped_64_vs_32(
    header_64: PrivateHeader,
    header_32: PrivateHeader,
    *,
    library: str | None = None,
    kinds: set[str] | None = None,
    include_regex: str | None = None,
    exclude_regex: str | None = None,
) -> ParityResult:
    """Compare active symbols in a 64-bit wrapped*_private.h against its 32-bit wrapped32 counterpart."""
    from pathlib import Path

    allowed_kinds = kinds if kinds is not None else {"func", "data"}
    inc_re = re.compile(include_regex) if include_regex else None
    exc_re = re.compile(exclude_regex) if exclude_regex else None

    def _keep(sym: str, entry: HeaderEntry) -> bool:
        if entry.kind not in allowed_kinds:
            return False
        if inc_re and not inc_re.search(sym):
            return False
        if exc_re and exc_re.search(sym):
            return False
        return True

    active_64 = {
        sym: entries[0]
        for sym, entries in sorted(header_64.active_by_symbol.items())
        if _keep(sym, entries[0])
    }
    active_32 = {
        sym: entries[0]
        for sym, entries in sorted(header_32.active_by_symbol.items())
        if _keep(sym, entries[0])
    }

    missing_in_32: list[HeaderEntry] = []
    commented_only_in_32: list[HeaderEntry] = []
    shared_count = 0

    for sym, entry64 in active_64.items():
        if sym in active_32:
            shared_count += 1
        elif sym in header_32.commented_by_symbol:
            commented_only_in_32.append(entry64)
        else:
            missing_in_32.append(entry64)

    only_in_32 = [
        entry32 for sym, entry32 in active_32.items() if sym not in active_64
    ]

    lib_name = library or Path(header_64.path).stem.removesuffix("_private")
    return ParityResult(
        library=lib_name,
        header_64_path=header_64.path,
        header_32_path=header_32.path,
        active_64_count=len(active_64),
        active_32_count=len(active_32),
        shared_active_count=shared_count,
        missing_in_32=missing_in_32,
        commented_only_in_32=commented_only_in_32,
        only_in_32=only_in_32,
    )
