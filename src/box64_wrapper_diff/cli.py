# SPDX-License-Identifier: MIT
"""Command-line interface for box64-wrapper-diff."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

from .differ import DiffResult, diff_symbols
from .elf_parser import ElfError, ElfInfo, parse_elf_symbols
from .private_header import merge_stubs, parse_private_header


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


def _cmd_diff(args: argparse.Namespace) -> int:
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
        help="Compare a shared library (.so) against a Box64 wrapped*_private.h header.",
    )
    p_diff.add_argument("so_path", help="Path to the ELF shared library (.so).")
    p_diff.add_argument("private_h", help="Path to Box64's wrapped*_private.h file.")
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

    return parser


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
