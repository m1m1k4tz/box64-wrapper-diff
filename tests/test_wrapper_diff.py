# SPDX-License-Identifier: MIT
"""Unit tests for ELF32/ELF64 symbol parsing, private header parsing, and diff/merge."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from box64_wrapper_diff.cli import main
from box64_wrapper_diff.differ import diff_symbols
from box64_wrapper_diff.elf_parser import (
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    SHN_ABS,
    SHN_UNDEF,
    SHT_DYNSYM,
    SHT_GNU_VERDEF,
    SHT_GNU_VERSYM,
    STB_GLOBAL,
    STB_GNU_UNIQUE,
    STB_LOCAL,
    STB_WEAK,
    STT_FUNC,
    STT_GNU_IFUNC,
    STT_OBJECT,
    STT_TLS,
    STV_DEFAULT,
    STV_HIDDEN,
    VER_FLG_BASE,
    VERSYM_HIDDEN,
    ElfError,
    parse_elf_symbols,
)
from box64_wrapper_diff.private_header import merge_stubs, parse_private_header_text


def _build_synthetic_elf(
    *,
    elf_class: int = ELFCLASS64,
    symbols: list[tuple[str, int, int, int, int, int, int]] | None = None,
    verdefs: list[tuple[int, int, str]] | None = None,
) -> bytes:
    """Build a minimal valid ELF32 or ELF64 little-endian shared object in memory.

    Each symbol tuple is: (name, bind, stype, vis, shndx, size, versym_raw).
    Each verdef tuple is: (vd_ndx, vd_flags, version_name).
    """
    is_64 = elf_class == ELFCLASS64
    symbols = symbols or []
    verdefs = verdefs or []

    # Build .dynstr
    strtab = bytearray(b"\x00")
    str_offsets: dict[str, int] = {"": 0}

    def add_str(s: str) -> int:
        if s not in str_offsets:
            str_offsets[s] = len(strtab)
            strtab.extend(s.encode("utf-8") + b"\x00")
        return str_offsets[s]

    for name, *_ in symbols:
        add_str(name)
    for _ndx, _flags, vname in verdefs:
        add_str(vname)

    # Build .dynsym (entry 0 is always null symbol)
    dynsym = bytearray()
    versym_entries: list[int] = [0]
    if is_64:
        sym_fmt = "<IBBHQQ"
        dynsym.extend(struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0))
    else:
        sym_fmt = "<IIIBBH"
        dynsym.extend(struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0))

    for name, bind, stype, vis, shndx, size, ver_raw in symbols:
        st_name = add_str(name)
        st_info = ((bind & 0xF) << 4) | (stype & 0xF)
        st_other = vis & 0x3
        if is_64:
            dynsym.extend(struct.pack(sym_fmt, st_name, st_info, st_other, shndx, 0x1000, size))
        else:
            dynsym.extend(struct.pack(sym_fmt, st_name, 0x1000, size, st_info, st_other, shndx))
        versym_entries.append(ver_raw)

    # Build .gnu.version
    versym_blob = struct.pack(f"<{len(versym_entries)}H", *versym_entries)

    # Build .gnu.version_d
    verdef_blob = bytearray()
    for i, (vd_ndx, vd_flags, vname) in enumerate(verdefs):
        entry_size = 20 + 8
        vd_next = entry_size if i + 1 < len(verdefs) else 0
        verdef_blob.extend(struct.pack("<HHHHIII", 1, vd_flags, vd_ndx, 1, 0, 20, vd_next))
        verdef_blob.extend(struct.pack("<II", add_str(vname), 0))

    # Layout: ELF header + sections data + section headers
    ehdr_size = 64 if is_64 else 52
    shdr_fmt = "<IIQQQQIIQQ" if is_64 else "<IIIIIIIIII"
    shdr_size = struct.calcsize(shdr_fmt)

    # Sections: 0=NULL, 1=.dynstr (SHT_STRTAB=3), 2=.dynsym, 3=.gnu.version, 4=.gnu.version_d
    sec_payloads = [bytes(strtab), bytes(dynsym), versym_blob, bytes(verdef_blob)]
    offsets: list[int] = []
    body = bytearray()
    cur = ehdr_size
    for payload in sec_payloads:
        pad = (8 - (cur % 8)) % 8
        body.extend(b"\x00" * pad)
        cur += pad
        offsets.append(cur)
        body.extend(payload)
        cur += len(payload)

    pad = (8 - (cur % 8)) % 8
    body.extend(b"\x00" * pad)
    shoff = cur + pad

    shdrs = bytearray()
    # 0: NULL
    shdrs.extend(struct.pack(shdr_fmt, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    # 1: .dynstr
    shdrs.extend(struct.pack(shdr_fmt, 0, 3, 0, 0, offsets[0], len(strtab), 0, 0, 1, 0))
    # 2: .dynsym (link=1)
    shdrs.extend(
        struct.pack(
            shdr_fmt,
            0,
            SHT_DYNSYM,
            0,
            0,
            offsets[1],
            len(dynsym),
            1,
            1,
            8,
            struct.calcsize(sym_fmt),
        )
    )
    # 3: .gnu.version (link=2)
    shdrs.extend(
        struct.pack(shdr_fmt, 0, SHT_GNU_VERSYM, 0, 0, offsets[2], len(versym_blob), 2, 0, 2, 2)
    )
    # 4: .gnu.version_d (link=1, info=len(verdefs))
    shdrs.extend(
        struct.pack(
            shdr_fmt,
            0,
            SHT_GNU_VERDEF,
            0,
            0,
            offsets[3],
            len(verdef_blob),
            1,
            len(verdefs),
            4,
            0,
        )
    )

    e_ident = struct.pack("<4sBBBB8s", b"\x7fELF", elf_class, ELFDATA2LSB, 1, 0, b"\x00" * 8)
    e_machine = 62 if is_64 else 3
    if is_64:
        ehdr = e_ident + struct.pack(
            "<HHIQQQIHHHHHH", 3, e_machine, 1, 0, 0, shoff, 0, ehdr_size, 0, 0, shdr_size, 5, 0
        )
    else:
        ehdr = e_ident + struct.pack(
            "<HHIIIIIHHHHHH", 3, e_machine, 1, 0, 0, shoff, 0, ehdr_size, 0, 0, shdr_size, 5, 0
        )
    return ehdr + bytes(body) + bytes(shdrs)


class ElfParserTests(unittest.TestCase):
    def _parse_synthetic(self, elf_class: int, **kwargs):
        blob = _build_synthetic_elf(
            elf_class=elf_class,
            symbols=[
                ("foo_func", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 10, 64, 2),
                ("weak_func", STB_WEAK, STT_FUNC, STV_DEFAULT, 10, 32, 2),
                ("ifunc_impl", STB_GLOBAL, STT_GNU_IFUNC, STV_DEFAULT, 10, 16, 2),
                ("global_data", STB_GLOBAL, STT_OBJECT, STV_DEFAULT, 12, 8, 2),
                ("weak_data", STB_WEAK, STT_OBJECT, STV_DEFAULT, 12, 4, 2),
                ("tls_var", STB_GLOBAL, STT_TLS, STV_DEFAULT, 13, 8, 2),
                ("unique_obj", STB_GNU_UNIQUE, STT_OBJECT, STV_DEFAULT, 12, 16, 2),
                # Legacy non-default version of foo_func
                ("foo_func", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 10, 48, 3 | VERSYM_HIDDEN),
                # Filtered out:
                ("LIB_1.0", STB_GLOBAL, STT_OBJECT, STV_DEFAULT, SHN_ABS, 0, 2),
                ("undef_ext", STB_GLOBAL, STT_FUNC, STV_DEFAULT, SHN_UNDEF, 0, 0),
                ("local_sym", STB_LOCAL, STT_FUNC, STV_DEFAULT, 10, 16, 0),
                ("hidden_sym", STB_GLOBAL, STT_FUNC, STV_HIDDEN, 10, 16, 2),
                ("_init", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 10, 16, 0),
            ],
            verdefs=[
                (1, VER_FLG_BASE, "libdemo.so.1"),
                (2, 0, "DEMO_2.0"),
                (3, 0, "DEMO_1.0"),
            ],
        )
        with tempfile.NamedTemporaryFile(suffix=".so") as tmp:
            tmp.write(blob)
            tmp.flush()
            return parse_elf_symbols(tmp.name, **kwargs)

    def test_elf64_and_elf32_symbol_extraction_and_stubs(self):
        for elf_class, expected_bits, expected_machine in (
            (ELFCLASS64, 64, "x86_64"),
            (ELFCLASS32, 32, "x86"),
        ):
            with self.subTest(elf_class=expected_bits):
                info = self._parse_synthetic(elf_class)
                self.assertEqual(info.elf_class, expected_bits)
                self.assertEqual(info.machine, expected_machine)

                by_key = {s.key: s for s in info.symbols}
                self.assertEqual(
                    set(by_key),
                    {
                        "foo_func",
                        "weak_func",
                        "ifunc_impl",
                        "global_data",
                        "weak_data",
                        "tls_var",
                        "unique_obj",
                    },
                )
                self.assertEqual(by_key["foo_func"].to_wrapperhelper_stub(), "//GO(foo_func, ")
                self.assertEqual(by_key["foo_func"].version, "DEMO_2.0")
                self.assertTrue(by_key["foo_func"].is_default_version)
                self.assertEqual(by_key["weak_func"].to_wrapperhelper_stub(), "//GOW(weak_func, ")
                self.assertEqual(by_key["ifunc_impl"].to_wrapperhelper_stub(), "//GO(ifunc_impl, ")
                self.assertEqual(by_key["global_data"].to_wrapperhelper_stub(), "//DATA(global_data, ")
                self.assertEqual(by_key["weak_data"].to_wrapperhelper_stub(), "//DATAV(weak_data, ")
                self.assertEqual(by_key["tls_var"].to_wrapperhelper_stub(), "//DATA(tls_var, ")
                self.assertEqual(by_key["unique_obj"].to_wrapperhelper_stub(), "//DATA(unique_obj, ")

    def test_include_versions_and_boilerplate_flags(self):
        info = self._parse_synthetic(
            ELFCLASS64, include_versions=True, include_boilerplate=True
        )
        by_key = {s.key: s for s in info.symbols}
        self.assertIn("foo_func@DEMO_1.0", by_key)
        self.assertFalse(by_key["foo_func@DEMO_1.0"].is_default_version)
        self.assertEqual(
            by_key["foo_func@DEMO_1.0"].to_wrapperhelper_stub(), "//GO(foo_func@DEMO_1.0, "
        )
        self.assertIn("_init", by_key)

    def test_invalid_elf_raises(self):
        with tempfile.NamedTemporaryFile(suffix=".so") as tmp:
            tmp.write(b"not an elf file")
            tmp.flush()
            with self.assertRaises(ElfError):
                parse_elf_symbols(tmp.name)


class PrivateHeaderAndDiffTests(unittest.TestCase):
    SAMPLE_HEADER = """// SPDX-License-Identifier: MIT
#if !(defined(GO) && defined(GOM) && defined(GO2) && defined(DATA))
#error Meh...
#endif

DATA(global_data, 8)
GO(foo_func, iFi)
//GOW(weak_func, 
#ifdef STATICBUILD
//GO(old_only_static, vFv)
#else
GO(stale_func, vFv)
#endif
GO(weak_data, vFv)
"""

    def test_parse_diff_and_merge_sorted(self):
        blob = _build_synthetic_elf(
            elf_class=ELFCLASS64,
            symbols=[
                ("alpha_new", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 10, 16, 0),
                ("foo_func", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 10, 16, 0),
                ("global_data", STB_GLOBAL, STT_OBJECT, STV_DEFAULT, 12, 8, 0),
                ("weak_func", STB_WEAK, STT_FUNC, STV_DEFAULT, 10, 16, 0),
                ("weak_data", STB_WEAK, STT_OBJECT, STV_DEFAULT, 12, 4, 0),
                ("zeta_weak", STB_WEAK, STT_FUNC, STV_DEFAULT, 10, 16, 0),
            ],
        )
        with tempfile.NamedTemporaryFile(suffix=".so") as tmp:
            tmp.write(blob)
            tmp.flush()
            elf_info = parse_elf_symbols(tmp.name)

        header = parse_private_header_text(self.SAMPLE_HEADER, path="wrappeddemo_private.h")
        result = diff_symbols(elf_info, header)

        self.assertEqual([s.key for s in result.missing], ["alpha_new", "zeta_weak"])
        self.assertEqual([s.key for s in result.commented_only], ["weak_func"])
        self.assertEqual([e.symbol for e in result.stale_active], ["stale_func"])
        self.assertEqual(len(result.kind_mismatches), 1)
        self.assertEqual(result.kind_mismatches[0].symbol, "weak_data")

        merged = merge_stubs(self.SAMPLE_HEADER, result.missing, mode="sorted")
        lines = merged.splitlines()
        # Guard stays intact at top
        self.assertEqual(lines[0], "// SPDX-License-Identifier: MIT")
        self.assertEqual(lines[3], "#endif")
        # alpha_new inserted before foo_func / global_data (top-level alphabetical)
        self.assertLess(lines.index("//GO(alpha_new, "), lines.index("DATA(global_data, 8)"))
        # zeta_weak inserted at end after weak_data
        self.assertEqual(lines[-1], "//GOW(zeta_weak, ")

        appended = merge_stubs(self.SAMPLE_HEADER, result.missing, mode="append")
        self.assertTrue(appended.endswith("\n//GO(alpha_new, \n//GOW(zeta_weak, \n"))

    def test_cli_json_and_exit_code(self):
        blob = _build_synthetic_elf(
            elf_class=ELFCLASS64,
            symbols=[("brand_new", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 10, 16, 0)],
        )
        with tempfile.TemporaryDirectory() as td:
            so_path = Path(td) / "libdemo.so"
            hdr_path = Path(td) / "wrappeddemo_private.h"
            out_path = Path(td) / "diff.json"
            so_path.write_bytes(blob)
            hdr_path.write_text(
                "// SPDX-License-Identifier: MIT\n#if !(defined(GO))\n#error x\n#endif\n",
                encoding="utf-8",
            )
            rc = main(
                [
                    "diff",
                    str(so_path),
                    str(hdr_path),
                    "--format",
                    "json",
                    "--exit-nonzero",
                    "-o",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["missing"], 1)
            self.assertEqual(payload["missing"][0]["stub"], "//GO(brand_new, ")


class LiveBox64ValidationTests(unittest.TestCase):
    """Optional live validation against a local Box64 checkout and host libz.so.1."""

    def test_live_libz_matches_readelf_and_box64_header(self):
        box64_repo = os.environ.get("BOX64_REPO")
        libz = Path("/lib/x86_64-linux-gnu/libz.so.1")
        if not box64_repo or not libz.exists():
            self.skipTest("Set BOX64_REPO and run on a Linux host with libz.so.1")

        header_path = Path(box64_repo) / "src/wrapped/wrappedlibz_private.h"
        self.assertTrue(header_path.exists())

        elf_info = parse_elf_symbols(libz)
        # Cross-check pure-Python ELF parser against binutils readelf -Ws
        out = subprocess.check_output(["readelf", "-Ws", str(libz)], text=True)
        readelf_syms: set[str] = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            stype, bind, vis, ndx, name = parts[3], parts[4], parts[5], parts[6], parts[7]
            if ndx in ("UND", "ABS") or bind not in ("GLOBAL", "WEAK"):
                continue
            if vis not in ("DEFAULT", "PROTECTED") or stype not in ("FUNC", "IFUNC", "OBJECT", "TLS"):
                continue
            if "@@" in name:
                name = name.split("@@", 1)[0]
            elif "@" in name:
                continue
            readelf_syms.add(name)

        self.assertEqual({s.key for s in elf_info.symbols}, readelf_syms)

        from box64_wrapper_diff.private_header import parse_private_header

        result = diff_symbols(elf_info, parse_private_header(header_path))
        self.assertEqual(result.exported_count, len(readelf_syms))
        self.assertEqual(len(result.kind_mismatches), 0)
        self.assertEqual(len(result.stale_active), 0)

    def test_live_from_log_resolves_libz_missing_symbol(self):
        box64_repo = os.environ.get("BOX64_REPO")
        libz = Path("/lib/x86_64-linux-gnu/libz.so.1")
        if not box64_repo or not libz.exists():
            self.skipTest("Set BOX64_REPO and run on a Linux host with libz.so.1")

        sample_log = (
            "Using native(wrapped) libz.so.1\n"
            "Error: PltResolver: Symbol crc32_combine_gen(ver 2: crc32_combine_gen@ZLIB_1.2.12) "
            "not found, cannot apply R_X86_64_JUMP_SLOT 0x104020 in app\n"
            "Error: Symbol gzprintf not found, cannot apply R_X86_64_JUMP_SLOT @0x104028 (0x0) "
            "in app (ver=0 / (none))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "crash.log"
            out_path = Path(td) / "triage.json"
            log_path.write_text(sample_log, encoding="utf-8")
            rc = main(
                [
                    "diff",
                    "--from-log",
                    str(log_path),
                    "--box64-repo",
                    box64_repo,
                    "--format",
                    "json",
                    "--exit-nonzero",
                    "-o",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            by_sym = {m["symbol"]: m for m in payload["resolved_matches"]}
            self.assertIn("crc32_combine_gen", by_sym)
            self.assertEqual(by_sym["crc32_combine_gen"]["status"], "missing")
            self.assertEqual(
                by_sym["crc32_combine_gen"]["elf_symbol"]["stub"],
                "//GO(crc32_combine_gen, ",
            )
            self.assertIn("gzprintf", by_sym)
            self.assertEqual(by_sym["gzprintf"]["status"], "commented_only")


class LogParserTests(unittest.TestCase):
    def test_parse_box64_log_variants(self):
        from box64_wrapper_diff.log_parser import parse_box64_log

        sample = """
        Using native(wrapped) libfoo.so.1
        Using emulated libgame.so
        Warning: Cannot dlopen("libmissing.so.2"/0x7f00, 2)
        Error: Symbol alpha_sym not found, cannot apply R_X86_64_JUMP_SLOT @0x1234 (0x0) in app (ver=0 / (none))
        Error: PltResolver: Symbol beta_sym(ver 3: beta_sym@FOO_1.0) not found, cannot apply R_X86_64_JUMP_SLOT 0x5678 in libgame.so (local_maplib=0x0, global maplib=0x1, deepbind=0)
        Symbol "gamma_sym" not found in 0x9999(libfoo.so.1)
        """
        parsed = parse_box64_log(sample)
        self.assertFalse(parsed.is_32bit)
        self.assertEqual(parsed.native_wrapped_libs, ["libfoo.so.1"])
        self.assertEqual(parsed.emulated_libs, ["libgame.so"])
        self.assertEqual(parsed.dlopen_failures, ["libmissing.so.2"])
        syms = {e.symbol: e for e in parsed.missing_symbols}
        self.assertEqual(set(syms), {"alpha_sym", "beta_sym", "gamma_sym"})
        self.assertEqual(syms["beta_sym"].version, "FOO_1.0")
        self.assertEqual(syms["gamma_sym"].hint_lib, "libfoo.so.1")


class LintAndParityTests(unittest.TestCase):
    def test_lint_sret_arity_ifdef_and_custom_structs(self):
        from box64_wrapper_diff.private_header import lint_private_header, parse_private_header_text

        header_text = """\
#if !(defined(GO) && defined(GOM) && defined(GO2) && defined(DATA))
#error Meh....
#endif
//%S J SDL2_GUID_t uuuu
GOS(SDL_JoystickGetDeviceGUID, JFEi)
#ifdef HAVE_LD80BITS
GOS(strtold, pEEpBp_)
GOW(strtold_l, DEpBp_a)
#else
//GOS(strtold, KEpBp_)
GOW2(strtold_l, KEpBp_a, strtod_l)
#endif
GOS(good_strtold, pEEppBp_)
GO(madvise, iEpLi)
GO(posix_madvise, iEpLi)
GO2(__madvise, iEEpLi, my_madvise)
GO(bad_cc, iQii)
GO(bad_type, iE?)
"""
        parsed = parse_private_header_text(header_text, path="src/wrapped32/wrappedtest_private.h")
        self.assertIn("J", parsed.custom_struct_letters)
        self.assertEqual(parsed.active_by_symbol["strtold"][0].condition, "defined(HAVE_LD80BITS)")
        self.assertEqual(parsed.commented_by_symbol["strtold"][0].condition, "!(defined(HAVE_LD80BITS))")

        findings = lint_private_header(parsed, is_32bit=True)
        by_sym_code = {(f.symbol, f.code): f for f in findings}
        # Custom //%S J struct, good_strtold (pEEppBp_), and wrapped GO2(__madvise) must pass cleanly
        self.assertNotIn("SDL_JoystickGetDeviceGUID", {f.symbol for f in findings})
        self.assertNotIn("good_strtold", {f.symbol for f in findings})
        self.assertNotIn("__madvise", {f.symbol for f in findings})
        # Broken pEEpBp_ sret arity + raw 16K-unsafe madvise + #ifdef branch mismatch + bad CC/type must be caught
        self.assertIn(("strtold", "sret_endptr_arity_hazard"), by_sym_code)
        self.assertEqual(by_sym_code[("strtold", "sret_endptr_arity_hazard")].severity, "error")
        self.assertIn(("madvise", "raw_pagesize_sensitive_wrapper"), by_sym_code)
        self.assertEqual(by_sym_code[("madvise", "raw_pagesize_sensitive_wrapper")].severity, "error")
        self.assertIn(("posix_madvise", "raw_pagesize_sensitive_wrapper"), by_sym_code)
        self.assertIn(("strtold", "ifdef_branch_partial_coverage"), by_sym_code)
        self.assertIn(("bad_cc", "invalid_calling_convention"), by_sym_code)
        self.assertIn(("bad_type", "unknown_type_letter"), by_sym_code)

    def test_lint_valist_and_itimerspec_hazards(self):
        from box64_wrapper_diff.private_header import lint_private_header, parse_private_header_text

        h64 = parse_private_header_text(
            "GO(PR_vsnprintf, uFpupp)\n"
            "GOW(xmlStrVPrintf, iFpipp)\n"
            "GO(good_vsnprintf, iFpLpA)\n"
            "GOM(SDL_vsnprintf, iFEpLpp)\n",
            path="src/wrapped/wrappeddemo_private.h",
        )
        f64 = {(f.symbol, f.code): f for f in lint_private_header(h64, is_32bit=False)}
        self.assertIn(("PR_vsnprintf", "raw_valist_printf_wrapper"), f64)
        self.assertEqual(f64[("PR_vsnprintf", "raw_valist_printf_wrapper")].severity, "error")
        self.assertIn(("xmlStrVPrintf", "raw_valist_printf_wrapper"), f64)
        self.assertNotIn("good_vsnprintf", {sym for sym, _ in f64})
        self.assertNotIn("SDL_vsnprintf", {sym for sym, _ in f64})

        h32 = parse_private_header_text(
            "GO(timerfd_settime, iEirLL_BLL_)\n"
            "GO(timer_gettime, iEpBLL_)\n"
            "GO(timerfd_gettime, iEiBLLLL_)\n",
            path="src/wrapped32/wrappedlibc_private.h",
        )
        f32 = {(f.symbol, f.code): f for f in lint_private_header(h32, is_32bit=True)}
        self.assertIn(("timerfd_settime", "box32_itimerspec_size_hazard"), f32)
        self.assertEqual(f32[("timerfd_settime", "box32_itimerspec_size_hazard")].severity, "error")
        self.assertIn(("timer_gettime", "box32_itimerspec_size_hazard"), f32)
        self.assertNotIn("timerfd_gettime", {sym for sym, _ in f32})

    def test_parity_diff_64_vs_32(self):
        from box64_wrapper_diff.differ import diff_wrapped_64_vs_32
        from box64_wrapper_diff.private_header import parse_private_header_text

        h64 = parse_private_header_text(
            "GO(foo, iFi)\nGO(bar, vFv)\nGO(baz, pFp)\n",
            path="src/wrapped/wrappeddemo_private.h",
        )
        h32 = parse_private_header_text(
            "GO(foo, iEi)\n//GO(bar, vEv)\nGO(only32, vEv)\n",
            path="src/wrapped32/wrappeddemo_private.h",
        )
        parity = diff_wrapped_64_vs_32(h64, h32)
        self.assertEqual(parity.library, "wrappeddemo")
        self.assertEqual(parity.shared_active_count, 1)
        self.assertEqual([e.symbol for e in parity.missing_in_32], ["baz"])
        self.assertEqual([e.symbol for e in parity.commented_only_in_32], ["bar"])
        self.assertEqual([e.symbol for e in parity.only_in_32], ["only32"])

    def test_ldconfig_recognizes_rv64_la64_ppc64(self):
        from unittest import mock
        from box64_wrapper_diff.log_parser import _load_ldconfig_cache

        with tempfile.TemporaryDirectory() as td:
            fake_rv = Path(td) / "librv.so.1"
            fake_la = Path(td) / "libla.so.1"
            fake_i386 = Path(td) / "lib32.so.1"
            for p in (fake_rv, fake_la, fake_i386):
                p.write_bytes(b"\x7fELF")

            fake_out = (
                f"\tlibrv.so.1 (libc6, double-float, RISC-V) => {fake_rv}\n"
                f"\tlibla.so.1 (libc6, LoongArch) => {fake_la}\n"
                f"\tlib32.so.1 (libc6) => {fake_i386}\n"
            )
            with mock.patch("subprocess.check_output", return_value=fake_out):
                cache64 = _load_ldconfig_cache(is_32bit=False)
                cache32 = _load_ldconfig_cache(is_32bit=True)
            self.assertIn("librv.so.1", cache64)
            self.assertIn("libla.so.1", cache64)
            self.assertNotIn("lib32.so.1", cache64)
            self.assertIn("lib32.so.1", cache32)
            self.assertNotIn("librv.so.1", cache32)

    def test_live_cli_lint_and_parity_on_box64_repo(self):
        box64_repo = os.environ.get("BOX64_REPO")
        if not box64_repo or not Path(box64_repo).is_dir():
            self.skipTest("Set BOX64_REPO to run live lint & parity CLI checks")

        with tempfile.TemporaryDirectory() as td:
            lint_out = Path(td) / "lint.json"
            rc_lint = main(
                [
                    "lint",
                    str(Path(box64_repo) / "src" / "wrapped32" / "wrappedlibc_private.h"),
                    "--format",
                    "json",
                    "-o",
                    str(lint_out),
                ]
            )
            self.assertEqual(rc_lint, 0)
            lint_data = json.loads(lint_out.read_text(encoding="utf-8"))
            self.assertEqual(lint_data["bits"], 32)
            self.assertIsInstance(lint_data["errors"], int)
            self.assertGreaterEqual(lint_data["errors"], 0)
            self.assertEqual(
                lint_data["total_findings"],
                len(lint_data["findings"]),
            )

            parity_out = Path(td) / "parity.json"
            rc_par = main(
                [
                    "parity",
                    "--box64-repo",
                    box64_repo,
                    "--lib",
                    "wrappedlibc",
                    "--format",
                    "json",
                    "-o",
                    str(parity_out),
                ]
            )
            self.assertEqual(rc_par, 0)
            par_data = json.loads(parity_out.read_text(encoding="utf-8"))
            self.assertEqual(par_data["compared_libraries"], 1)
            self.assertGreater(par_data["libraries"][0]["summary"]["shared_active"], 500)


if __name__ == "__main__":
    unittest.main()
