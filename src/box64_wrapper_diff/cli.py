# SPDX-License-Identifier: MIT
"""Command-line interface for box64-wrapper-diff."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

from .arity_audit import ArityAuditResult, audit_wrapper_arity
from .differ import DiffResult, ParityResult, diff_symbols, diff_wrapped_64_vs_32
from .elf_parser import ElfError, ElfInfo, parse_elf_symbols
from .log_parser import LogTriageResult, triage_log
from .private_header import LintFinding, lint_private_header, merge_stubs, parse_private_header


def _add_elf_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--include-versions",
        action="store_true",
        help="Include non-default legacy ELF symbol versions (sym@VER).",
    )
    parser.add_argument(
        "--include-boilerplate",
        action="store_true",
        help="Include linker/CRT boilerplate symbols (_init, _fini, _end, etc.).",
    )
    parser.add_argument(
        "--kind",
        choices=("all", "func", "data"),
        default="all",
        help="Filter exported symbols to functions, data objects, or all (default: all).",
    )
    parser.add_argument(
        "--include-regex",
        default=None,
        help="Only include symbols matching this regular expression.",
    )
    parser.add_argument(
        "--exclude-regex",
        default=None,
        help="Exclude symbols matching this regular expression.",
    )
    parser.add_argument(
        "--exclude-version-regex",
        default=None,
        help="Exclude symbols whose ELF version string matches this regex (e.g. 'PRIVATE$').",
    )


def _kinds_from_arg(kind_arg: str) -> set[str]:
    if kind_arg == "all":
        return {"func", "data"}
    return {kind_arg}


def _format_diff_text(
    result: DiffResult,
    *,
    show_commented: bool = False,
    show_stale: bool = False,
    show_binding_mismatches: bool = False,
) -> str:
    elf = result.elf_info
    lines: list[str] = []
    soname_str = f" (SONAME: {elf.soname})" if elf.soname else ""
    lines.append(
        f"ELF: {elf.path} [ELF{elf.elf_class} {elf.endian}-endian {elf.machine}]{soname_str}"
    )
    lines.append(f"Header: {result.header.path}")
    lines.append(
        "Summary: "
        f"{result.exported_count} exported | "
        f"{len(result.wrapped)} wrapped | "
        f"{len(result.commented_only)} commented | "
        f"{len(result.missing)} missing | "
        f"{len(result.stale_active)} stale-active"
    )

    if result.missing:
        lines.append("")
        lines.append(f"Missing from private header ({len(result.missing)}):")
        for sym in result.missing:
            ver = f" [@@{sym.version}]" if sym.version and sym.is_default_version else ""
            size_info = f" size={sym.size}" if sym.kind == "data" else ""
            lines.append(
                f"  {sym.key:<40} {sym.elf_type:<6} {sym.binding:<6}{size_info}{ver}"
                f"  ->  {sym.to_wrapperhelper_stub()}"
            )

    if result.kind_mismatches:
        lines.append("")
        lines.append(f"Kind mismatches ({len(result.kind_mismatches)}):")
        for m in result.kind_mismatches:
            lines.append(
                f"  {m.symbol:<40} ELF={m.elf_type} vs {m.header_macro} (line {m.line_number})"
            )

    if show_binding_mismatches and result.binding_mismatches:
        lines.append("")
        lines.append(f"Binding mismatches ({len(result.binding_mismatches)}):")
        for m in result.binding_mismatches:
            lines.append(
                f"  {m.symbol:<40} ELF={m.elf_binding} vs {m.header_macro} (line {m.line_number})"
            )

    if show_commented and result.commented_only:
        lines.append("")
        lines.append(f"Present only as commented entries ({len(result.commented_only)}):")
        for sym in result.commented_only:
            lines.append(f"  {sym.key:<40} {sym.elf_type:<6} {sym.binding:<6}")

    if show_stale and result.stale_active:
        lines.append("")
        lines.append(f"Active in header but absent from .so ({len(result.stale_active)}):")
        for e in result.stale_active:
            lines.append(f"  {e.symbol:<40} {e.macro:<6} (line {e.line_number})")

    return "\n".join(lines) + "\n"


def _format_inspect_text(elf: ElfInfo, syms: list) -> str:
    soname_str = f" (SONAME: {elf.soname})" if elf.soname else ""
    lines = [
        f"ELF: {elf.path} [ELF{elf.elf_class} {elf.endian}-endian {elf.machine}]{soname_str}",
        f"Exported symbols ({len(syms)}):",
    ]
    for sym in syms:
        ver = f" [@@{sym.version}]" if sym.version and sym.is_default_version else ""
        size_info = f" size={sym.size}" if sym.kind == "data" else ""
        lines.append(f"  {sym.key:<40} {sym.elf_type:<6} {sym.binding:<6}{size_info}{ver}")
    return "\n".join(lines) + "\n"


def _format_log_triage_text(res: LogTriageResult) -> str:
    log = res.parsed_log
    lines = [
        f"Box64 log triage ({'32-bit' if log.is_32bit else '64-bit'}): "
        f"{len(log.native_wrapped_libs)} wrapped libs | "
        f"{len(log.missing_symbols)} missing symbols | "
        f"{len(log.dlopen_failures)} dlopen failures",
    ]
    if log.dlopen_failures:
        lines.append("")
        lines.append(f"dlopen / needed-lib failures ({len(log.dlopen_failures)}):")
        for lib in log.dlopen_failures:
            lines.append(f"  {lib}")

    if res.resolved_matches:
        lines.append("")
        lines.append(f"Resolved missing symbols ({len(res.resolved_matches)}):")
        for m in res.resolved_matches:
            stub = m.elf_symbol.to_wrapperhelper_stub() if m.elf_symbol else ""
            lines.append(
                f"  {m.event.lookup_key:<36} [{m.status:<14}] {m.library_name} "
                f"({m.private_header})  ->  {stub}"
            )

    if res.unresolved_symbols:
        lines.append("")
        lines.append(f"Unresolved symbols ({len(res.unresolved_symbols)}):")
        for ev in res.unresolved_symbols:
            hint = f" (hint: {ev.hint_lib})" if ev.hint_lib else ""
            lines.append(f"  {ev.lookup_key:<36} {ev.severity}{hint}")

    return "\n".join(lines) + "\n"


def _run_from_log(
    log_path: str,
    box64_repo: str | None,
    *,
    bits: int | None = None,
    so_search_dirs: list[str] | None = None,
    extra_libs: list[str] | None = None,
    include_versions: bool = False,
    fmt: str = "text",
    output_path: str | None = None,
    exit_nonzero: bool = False,
) -> int:
    if not box64_repo:
        print("error: --box64-repo (or $BOX64_REPO) is required with --from-log / from-log", file=sys.stderr)
        return 2
    if log_path == "-":
        log_text = sys.stdin.read()
    else:
        log_text = Path(log_path).read_text(encoding="utf-8", errors="replace")

    res = triage_log(
        log_text,
        box64_repo,
        bits=bits,
        so_search_dirs=so_search_dirs,
        extra_libs=extra_libs,
        include_versions=include_versions,
    )
    if fmt == "json":
        output = json.dumps(res.to_dict(), indent=2) + "\n"
    elif fmt == "stubs":
        stubs = [
            m.elf_symbol.to_wrapperhelper_stub()
            for m in res.resolved_matches
            if m.elf_symbol is not None and m.status == "missing"
        ]
        output = ("\n".join(stubs) + "\n") if stubs else ""
    else:
        output = _format_log_triage_text(res)

    if output_path:
        Path(output_path).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if exit_nonzero and (res.resolved_matches or res.unresolved_symbols or res.parsed_log.dlopen_failures):
        return 1
    return 0


def _cmd_from_log(args: argparse.Namespace) -> int:
    return _run_from_log(
        args.log_path,
        args.box64_repo,
        bits=args.bits,
        so_search_dirs=args.so_search_dir,
        extra_libs=args.lib,
        include_versions=args.include_versions,
        fmt=args.format,
        output_path=args.output,
        exit_nonzero=args.exit_nonzero,
    )


def _cmd_diff(args: argparse.Namespace) -> int:
    if args.from_log:
        return _run_from_log(
            args.from_log,
            args.box64_repo,
            bits=args.bits,
            so_search_dirs=args.so_search_dir,
            extra_libs=args.lib,
            include_versions=args.include_versions,
            fmt=args.format,
            output_path=args.output,
            exit_nonzero=args.exit_nonzero,
        )
    if not args.so_path or not args.private_h:
        print("error: diff requires <so_path> <private_h> or --from-log <log_path>", file=sys.stderr)
        return 2
    elf_info = parse_elf_symbols(
        args.so_path,
        include_versions=args.include_versions,
        include_boilerplate=args.include_boilerplate,
    )
    header = parse_private_header(args.private_h)
    result = diff_symbols(
        elf_info,
        header,
        kinds=_kinds_from_arg(args.kind),
        include_regex=args.include_regex,
        exclude_regex=args.exclude_regex,
        exclude_version_regex=args.exclude_version_regex,
    )

    if args.format == "json":
        output = json.dumps(result.to_dict(), indent=2) + "\n"
    else:
        output = _format_diff_text(
            result,
            show_commented=args.show_commented,
            show_stale=args.show_stale,
            show_binding_mismatches=args.show_binding_mismatches,
        )

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if args.exit_nonzero and (result.missing or result.kind_mismatches):
        return 1
    return 0


def _cmd_stubs(args: argparse.Namespace) -> int:
    elf_info = parse_elf_symbols(
        args.so_path,
        include_versions=args.include_versions,
        include_boilerplate=args.include_boilerplate,
    )
    header = parse_private_header(args.private_h)
    result = diff_symbols(
        elf_info,
        header,
        kinds=_kinds_from_arg(args.kind),
        include_regex=args.include_regex,
        exclude_regex=args.exclude_regex,
        exclude_version_regex=args.exclude_version_regex,
    )

    stub_lines = [sym.to_wrapperhelper_stub() for sym in result.missing]
    output = ("\n".join(stub_lines) + "\n") if stub_lines else ""

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


def _cmd_merge(args: argparse.Namespace) -> int:
    elf_info = parse_elf_symbols(
        args.so_path,
        include_versions=args.include_versions,
        include_boilerplate=args.include_boilerplate,
    )
    header_path = Path(args.private_h)
    original_text = header_path.read_text(encoding="utf-8", errors="replace")
    header = parse_private_header(header_path)
    result = diff_symbols(
        elf_info,
        header,
        kinds=_kinds_from_arg(args.kind),
        include_regex=args.include_regex,
        exclude_regex=args.exclude_regex,
        exclude_version_regex=args.exclude_version_regex,
    )

    merged = merge_stubs(original_text, result.missing, mode=args.mode)
    if args.output:
        Path(args.output).write_text(merged, encoding="utf-8")
    else:
        sys.stdout.write(merged)
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    elf_info = parse_elf_symbols(
        args.so_path,
        include_versions=args.include_versions,
        include_boilerplate=args.include_boilerplate,
    )
    kinds = _kinds_from_arg(args.kind)
    inc_re = re.compile(args.include_regex) if args.include_regex else None
    exc_re = re.compile(args.exclude_regex) if args.exclude_regex else None
    exc_ver_re = re.compile(args.exclude_version_regex) if args.exclude_version_regex else None
    syms = [
        s
        for s in elf_info.symbols
        if s.kind in kinds
        and (inc_re is None or inc_re.search(s.key))
        and (exc_re is None or not exc_re.search(s.key))
        and (exc_ver_re is None or not (s.version and exc_ver_re.search(s.version)))
    ]
    if args.format == "json":
        payload = {
            "elf": {
                "path": elf_info.path,
                "class": elf_info.elf_class,
                "endian": elf_info.endian,
                "machine": elf_info.machine,
                "soname": elf_info.soname,
            },
            "symbols": [s.to_dict() for s in syms],
        }
        output = json.dumps(payload, indent=2) + "\n"
    elif args.format == "stubs":
        lines = [s.to_wrapperhelper_stub() for s in syms]
        output = ("\n".join(lines) + "\n") if lines else ""
    else:
        output = _format_inspect_text(elf_info, syms)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


def _cmd_lint(args: argparse.Namespace) -> int:
    header = parse_private_header(args.private_h)
    is_32bit = (args.bits == 32) if args.bits in (32, 64) else None
    findings = lint_private_header(header, is_32bit=is_32bit)
    if args.errors_only:
        findings = [f for f in findings if f.severity == "error"]

    if args.format == "json":
        payload = {
            "header": header.path,
            "bits": 32 if (is_32bit if is_32bit is not None else "wrapped32" in Path(header.path).as_posix()) else 64,
            "total_findings": len(findings),
            "errors": sum(1 for f in findings if f.severity == "error"),
            "warnings": sum(1 for f in findings if f.severity == "warning"),
            "findings": [f.to_dict() for f in findings],
        }
        output = json.dumps(payload, indent=2) + "\n"
    else:
        lines = [
            f"Lint: {header.path} ({len(findings)} finding(s): "
            f"{sum(1 for f in findings if f.severity == 'error')} error(s), "
            f"{sum(1 for f in findings if f.severity == 'warning')} warning(s))"
        ]
        for f in findings:
            lines.append(
                f"  line {f.line_number:<5} [{f.severity:<7}] {f.code:<30} {f.symbol}: {f.message}"
            )
        output = "\n".join(lines) + "\n"

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if args.exit_nonzero and findings:
        return 1
    return 0


def _cmd_parity(args: argparse.Namespace) -> int:
    import os

    repo = Path(args.box64_repo or os.environ.get("BOX64_REPO", "."))
    dir64 = repo / "src" / "wrapped"
    dir32 = repo / "src" / "wrapped32"
    if not dir64.is_dir() or not dir32.is_dir():
        print(
            f"error: {repo} does not contain both src/wrapped/ and src/wrapped32/",
            file=sys.stderr,
        )
        return 2

    headers64 = {p.stem.removesuffix("_private"): p for p in sorted(dir64.glob("wrapped*_private.h"))}
    headers32 = {p.stem.removesuffix("_private"): p for p in sorted(dir32.glob("wrapped*_private.h"))}

    if args.lib:
        wanted = {lib.removesuffix("_private.h").removesuffix("_private") for lib in args.lib}
        common_libs = sorted(lib for lib in wanted if lib in headers64 and lib in headers32)
        only_64_libs = sorted(lib for lib in wanted if lib in headers64 and lib not in headers32)
        only_32_libs = sorted(lib for lib in wanted if lib in headers32 and lib not in headers64)
    else:
        common_libs = sorted(set(headers64) & set(headers32))
        only_64_libs = sorted(set(headers64) - set(headers32))
        only_32_libs = sorted(set(headers32) - set(headers64))

    results: list[ParityResult] = []
    for lib in common_libs:
        h64 = parse_private_header(headers64[lib])
        h32 = parse_private_header(headers32[lib])
        results.append(
            diff_wrapped_64_vs_32(
                h64,
                h32,
                library=lib,
                kinds=_kinds_from_arg(args.kind),
                include_regex=args.include_regex,
                exclude_regex=args.exclude_regex,
            )
        )

    if args.format == "json":
        payload = {
            "box64_repo": str(repo),
            "compared_libraries": len(results),
            "only_in_wrapped64": only_64_libs,
            "only_in_wrapped32": only_32_libs,
            "total_missing_in_32": sum(len(r.missing_in_32) for r in results),
            "total_commented_only_in_32": sum(len(r.commented_only_in_32) for r in results),
            "libraries": [r.to_dict() for r in results],
        }
        output = json.dumps(payload, indent=2) + "\n"
    else:
        lines = [
            f"Box64 64-vs-32 wrapper parity ({repo}): "
            f"{len(results)} shared libs | {len(only_64_libs)} 64-bit-only | {len(only_32_libs)} 32-bit-only"
        ]
        for r in results:
            if not args.show_all and not r.missing_in_32 and not r.commented_only_in_32:
                continue
            lines.append(
                f"  {r.library:<32} 64={r.active_64_count:<5} 32={r.active_32_count:<5} "
                f"shared={r.shared_active_count:<5} missing_in_32={len(r.missing_in_32):<5} "
                f"commented_in_32={len(r.commented_only_in_32)}"
            )
            if args.lib:
                for e in r.missing_in_32[:50]:
                    lines.append(f"    [missing_in_32]   {e.symbol} ({e.macro} line {e.line_number})")
                for e in r.commented_only_in_32[:50]:
                    lines.append(f"    [commented_in_32] {e.symbol} ({e.macro} line {e.line_number})")
        output = "\n".join(lines) + "\n"

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if args.exit_nonzero and any(r.missing_in_32 or r.commented_only_in_32 for r in results):
        return 1
    return 0


def _add_log_args(parser: argparse.ArgumentParser) -> None:
    import os

    parser.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Path to Box64 checkout for mapping SONAMEs to wrapped*_private.h (default: $BOX64_REPO).",
    )
    parser.add_argument(
        "--bits",
        type=int,
        choices=(32, 64),
        default=None,
        help="Force 32-bit (src/wrapped32/) or 64-bit (src/wrapped/) lookup (default: auto from log).",
    )
    parser.add_argument(
        "--so-search-dir",
        action="append",
        default=[],
        help="Additional directory to search when resolving SONAMEs to host .so files (repeatable).",
    )
    parser.add_argument(
        "--lib",
        action="append",
        default=[],
        help="Additional library SONAME or path to include in symbol resolution (repeatable).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="box64-wrapper-diff",
        description=(
            "Diff exported ELF shared-library (.so) symbols against Box64's "
            "wrapped*_private.h headers and emit wrapperhelper-compatible stubs."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # diff
    p_diff = subparsers.add_parser(
        "diff",
        help="Compare a shared library (.so) against a Box64 wrapped*_private.h header (or --from-log).",
    )
    p_diff.add_argument("so_path", nargs="?", default=None, help="Path to the ELF shared library (.so).")
    p_diff.add_argument("private_h", nargs="?", default=None, help="Path to Box64's wrapped*_private.h file.")
    p_diff.add_argument(
        "--from-log",
        default=None,
        help="Parse a Box64 stderr log file (or '-' for stdin) to auto-resolve .so and wrapped*_private.h.",
    )
    _add_log_args(p_diff)
    _add_elf_filter_args(p_diff)
    p_diff.add_argument("--format", choices=("text", "json"), default="text")
    p_diff.add_argument("--show-commented", action="store_true", help="List symbols tracked only as comments.")
    p_diff.add_argument("--show-stale", action="store_true", help="List active header entries absent from .so.")
    p_diff.add_argument(
        "--show-binding-mismatches",
        action="store_true",
        help="Report GLOBAL vs WEAK mismatches between .so and active header macros.",
    )
    p_diff.add_argument(
        "--exit-nonzero",
        action="store_true",
        help="Exit with code 1 if missing symbols or kind mismatches are found.",
    )
    p_diff.add_argument("-o", "--output", default=None, help="Write report to file instead of stdout.")
    p_diff.set_defaults(func=_cmd_diff)

    # from-log
    p_log = subparsers.add_parser(
        "from-log",
        help="Parse a Box64 stderr/crash log, resolve host .so + wrapped*_private.h, and diff missing symbols.",
    )
    p_log.add_argument("log_path", help="Path to Box64 stderr/log file, or '-' to read from stdin.")
    _add_log_args(p_log)
    p_log.add_argument(
        "--include-versions",
        action="store_true",
        help="Include non-default legacy ELF symbol versions in full library diffs.",
    )
    p_log.add_argument("--format", choices=("text", "json", "stubs"), default="text")
    p_log.add_argument(
        "--exit-nonzero",
        action="store_true",
        help="Exit with code 1 if missing symbols or dlopen failures were found.",
    )
    p_log.add_argument("-o", "--output", default=None, help="Write output to file instead of stdout.")
    p_log.set_defaults(func=_cmd_from_log)

    # stubs
    p_stubs = subparsers.add_parser(
        "stubs",
        help="Emit wrapperhelper request stubs (//GO, //GOW, //DATA, //DATAV) for missing exports.",
    )
    p_stubs.add_argument("so_path", help="Path to the ELF shared library (.so).")
    p_stubs.add_argument("private_h", help="Path to Box64's wrapped*_private.h file.")
    _add_elf_filter_args(p_stubs)
    p_stubs.add_argument("-o", "--output", default=None, help="Write stubs to file instead of stdout.")
    p_stubs.set_defaults(func=_cmd_stubs)

    # merge
    p_merge = subparsers.add_parser(
        "merge",
        help="Output a wrapped*_private.h copy with missing wrapperhelper stubs merged in.",
    )
    p_merge.add_argument("so_path", help="Path to the ELF shared library (.so).")
    p_merge.add_argument("private_h", help="Path to Box64's wrapped*_private.h file.")
    _add_elf_filter_args(p_merge)
    p_merge.add_argument(
        "--mode",
        choices=("sorted", "append"),
        default="sorted",
        help="Insert stubs in alphabetical order (default) or append at EOF.",
    )
    p_merge.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write merged header to file (defaults to stdout; never mutates input unless targeted).",
    )
    p_merge.set_defaults(func=_cmd_merge)

    # inspect
    p_inspect = subparsers.add_parser(
        "inspect",
        help="List exported dynamic symbols from an ELF shared library (.so) directly.",
    )
    p_inspect.add_argument("so_path", help="Path to the ELF shared library (.so).")
    _add_elf_filter_args(p_inspect)
    p_inspect.add_argument("--format", choices=("text", "json", "stubs"), default="text")
    p_inspect.add_argument("-o", "--output", default=None, help="Write output to file instead of stdout.")
    p_inspect.set_defaults(func=_cmd_inspect)

    # lint
    p_lint = subparsers.add_parser(
        "lint",
        help="Static linter for Box64 wrapped*_private.h signatures, hidden-sret arity, and #ifdef coverage.",
    )
    p_lint.add_argument("private_h", help="Path to Box64's wrapped*_private.h file.")
    p_lint.add_argument(
        "--bits",
        type=int,
        choices=(32, 64),
        default=None,
        help="Force 32-bit or 64-bit signature grammar (default: auto-detect from path).",
    )
    p_lint.add_argument(
        "--errors-only",
        action="store_true",
        help="Only report severity=error findings (hide warnings).",
    )
    p_lint.add_argument("--format", choices=("text", "json"), default="text")
    p_lint.add_argument(
        "--exit-nonzero",
        action="store_true",
        help="Exit with code 1 if any lint findings are reported.",
    )
    p_lint.add_argument("-o", "--output", default=None, help="Write report to file instead of stdout.")
    p_lint.set_defaults(func=_cmd_lint)

    # parity
    p_parity = subparsers.add_parser(
        "parity",
        help="Compare 64-bit src/wrapped/*_private.h against 32-bit src/wrapped32/*_private.h.",
    )
    p_parity.add_argument(
        "--box64-repo",
        default=None,
        help="Path to Box64 checkout (default: $BOX64_REPO or '.').",
    )
    p_parity.add_argument(
        "--lib",
        action="append",
        default=[],
        help="Filter to specific wrapper name(s), e.g. wrappedlibc (repeatable).",
    )
    p_parity.add_argument("--kind", choices=("all", "func", "data"), default="all")
    p_parity.add_argument("--include-regex", default=None)
    p_parity.add_argument("--exclude-regex", default=None)
    p_parity.add_argument("--show-all", action="store_true", help="Show libraries with zero gaps too.")
    p_parity.add_argument("--format", choices=("text", "json"), default="text")
    p_parity.add_argument("--exit-nonzero", action="store_true")
    p_parity.add_argument("-o", "--output", default=None)
    p_parity.set_defaults(func=_cmd_parity)

    # check-arity
    p_arity = subparsers.add_parser(
        "check-arity",
        help="Audit wrapped*_private.h GOM/GOS/GO2 signature arities against my_*/my32_* C definitions.",
    )
    p_arity.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Path to Box64 checkout (default: $BOX64_REPO).",
    )
    p_arity.add_argument(
        "--bits",
        type=int,
        choices=(32, 64),
        default=32,
        help="Audit src/wrapped32/ (32, default) or src/wrapped/ (64).",
    )
    p_arity.add_argument(
        "--header",
        default=None,
        help="Optional substring filter on wrapped*_private.h filename (e.g. 'libc').",
    )
    p_arity.add_argument(
        "--critical-only",
        action="store_true",
        help="Only report critical arity/emu-shift mismatches (hide benign trailing-arg warnings).",
    )
    p_arity.add_argument("--format", choices=("text", "json"), default="text")
    p_arity.add_argument(
        "--exit-nonzero",
        action="store_true",
        help="Exit with code 1 if any reported mismatches are found.",
    )
    p_arity.add_argument("-o", "--output", default=None, help="Write report to file instead of stdout.")
    p_arity.set_defaults(func=_cmd_check_arity)

    return parser


def _format_arity_text(res: ArityAuditResult, *, critical_only: bool = False) -> str:
    items = [m for m in res.mismatches if not critical_only or m.severity == "critical"]
    lines = [
        f"Box64 {res.bits}-bit wrapper arity audit ({res.box64_repo}): "
        f"{res.checked_count} checked | {res.skipped_variadic} variadic skipped | "
        f"{res.unresolved_targets} unresolved | {len(items)} mismatches",
    ]
    if items:
        lines.append("")
        for m in items:
            hdr_name = Path(m.header_file).name
            c_name = Path(m.c_file).name
            lines.append(
                f"  [{m.severity.upper():8s}] {m.macro}({m.symbol}, {m.signature}) "
                f"[sig={m.sig_arity} vs c={m.c_arity}]  {hdr_name}:{m.header_line} -> {c_name}:{m.c_line}"
            )
            lines.append(f"             {m.target_func}({m.raw_params})")
            lines.append(f"             {m.reason}")
    return "\n".join(lines) + "\n"


def _cmd_check_arity(args: argparse.Namespace) -> int:
    if not args.box64_repo:
        print("error: --box64-repo (or $BOX64_REPO) is required for check-arity", file=sys.stderr)
        return 2
    res = audit_wrapper_arity(args.box64_repo, bits=args.bits, header_filter=args.header)
    if args.critical_only:
        res = ArityAuditResult(
            box64_repo=res.box64_repo,
            bits=res.bits,
            checked_count=res.checked_count,
            skipped_variadic=res.skipped_variadic,
            unresolved_targets=res.unresolved_targets,
            mismatches=[m for m in res.mismatches if m.severity == "critical"],
        )
    if args.format == "json":
        out = json.dumps(res.to_dict(), indent=2) + "\n"
    else:
        out = _format_arity_text(res, critical_only=args.critical_only)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if args.exit_nonzero and res.mismatches:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ElfError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
