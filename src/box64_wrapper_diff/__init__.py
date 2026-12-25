# SPDX-License-Identifier: MIT
"""ELF shared-library symbol differ and wrapperhelper stub generator for Box64."""

from .arity_audit import (
    ArityAuditResult,
    ArityMismatch,
    CFunctionArity,
    audit_wrapper_arity,
    count_signature_params,
    index_my_functions,
)
from .differ import (
    BindingMismatch,
    DiffResult,
    KindMismatch,
    ParityResult,
    diff_symbols,
    diff_wrapped_64_vs_32,
)
from .elf_parser import ElfError, ElfInfo, ElfSymbol, parse_elf_symbols
from .log_parser import (
    LogTriageResult,
    MissingSymbolEvent,
    ParsedBox64Log,
    ResolvedSymbolMatch,
    parse_box64_log,
    triage_log,
)
from .private_header import (
    HeaderEntry,
    LintFinding,
    PrivateHeader,
    lint_private_header,
    merge_stubs,
    parse_private_header,
)

__all__ = [
    "ArityAuditResult",
    "ArityMismatch",
    "BindingMismatch",
    "CFunctionArity",
    "DiffResult",
    "ElfError",
    "ElfInfo",
    "ElfSymbol",
    "HeaderEntry",
    "KindMismatch",
    "LintFinding",
    "LogTriageResult",
    "MissingSymbolEvent",
    "ParityResult",
    "ParsedBox64Log",
    "PrivateHeader",
    "ResolvedSymbolMatch",
    "audit_wrapper_arity",
    "count_signature_params",
    "diff_symbols",
    "diff_wrapped_64_vs_32",
    "index_my_functions",
    "lint_private_header",
    "merge_stubs",
    "parse_box64_log",
    "parse_elf_symbols",
    "parse_private_header",
    "triage_log",
]
