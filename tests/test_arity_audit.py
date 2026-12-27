# SPDX-License-Identifier: MIT
"""Unit tests for static wrapper arity auditing (check-arity)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from box64_wrapper_diff.arity_audit import audit_wrapper_arity, count_signature_params
from box64_wrapper_diff.cli import main


class TestArityAudit(unittest.TestCase):
    def test_count_signature_params_handles_structs_emu_and_sret(self) -> None:
        self.assertEqual(count_signature_params("iEEippi"), (5, False, True))
        self.assertEqual(count_signature_params("iEEpupuuuuu"), (9, False, True))
        self.assertEqual(count_signature_params("pEEpBp_"), (3, False, True))
        self.assertEqual(count_signature_params("pEEppBp_"), (4, False, True))
        self.assertEqual(count_signature_params("IEbiiiiiiiiilt_"), (1, False, False))
        self.assertEqual(count_signature_params("zFEpp"), (4, False, True))
        self.assertEqual(count_signature_params("iFEpV"), (2, True, True))
        self.assertEqual(count_signature_params("pEpOM"), (2, True, False))

    def test_audit_catches_strtof128_arity_bug_and_emu_shift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            w32 = repo / "src" / "wrapped32"
            w32.mkdir(parents=True)
            (w32 / "wrappedlibc_private.h").write_text(
                "GOS(strtof128, pEEpBp_)\n"
                "GOM(strfromf128, iEEpupuuuuu)\n"
                "GOM(bad_emu, vFEp)\n"
                "GO2(__realpath_chk, pEEppi, my32_realpath)\n",
                encoding="utf-8",
            )
            (w32 / "wrappedlibc.c").write_text(
                "EXPORT void* my32_strtof128(x64emu_t* emu, void* p, void* s, char** endp) { return p; }\n"
                "EXPORT int my32_strfromf128(x64emu_t* emu, void* s, uint32_t n, void* fmt, uint32_t pad, "
                "uint32_t v0, uint32_t v1, uint32_t v2, uint32_t v3) { return 0; }\n"
                "EXPORT void my32_bad_emu(void* s) {}\n"
                "EXPORT void* my32_realpath(x64emu_t* emu, void* path, void* resolved) { return resolved; }\n",
                encoding="utf-8",
            )

            res = audit_wrapper_arity(repo, bits=32)
            self.assertEqual(res.checked_count, 4)
            by_sym = {m.symbol: m for m in res.mismatches}
            self.assertNotIn("strfromf128", by_sym)
            self.assertIn("strtof128", by_sym)
            self.assertEqual(by_sym["strtof128"].severity, "critical")
            self.assertEqual(by_sym["strtof128"].sig_arity, 3)
            self.assertEqual(by_sym["strtof128"].c_arity, 4)
            self.assertIn("bad_emu", by_sym)
            self.assertEqual(by_sym["bad_emu"].severity, "critical")
            self.assertIn("__realpath_chk", by_sym)
            self.assertEqual(by_sym["__realpath_chk"].severity, "warning")

            out_json = repo / "audit.json"
            rc = main(
                [
                    "check-arity",
                    "--box64-repo",
                    str(repo),
                    "--bits",
                    "32",
                    "--critical-only",
                    "--format",
                    "json",
                    "--exit-nonzero",
                    "-o",
                    str(out_json),
                ]
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["critical_count"], 2)

    def test_altmy_prefix_avoids_cross_library_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            w32 = repo / "src" / "wrapped32"
            w32.mkdir(parents=True)
            (w32 / "wrappedsdl1.c").write_text(
                "EXPORT int my32_SDL_PeepEvents(x64emu_t* emu, void* evt, int n, int a, uint32_t mask) { return 0; }\n",
                encoding="utf-8",
            )
            (w32 / "wrappedsdl2.c").write_text(
                "#define ALTMY my32_2_\n"
                "EXPORT int my32_2_SDL_PeepEvents(x64emu_t* emu, void* evt, int n, uint32_t a, uint32_t lo, uint32_t hi) { return 0; }\n",
                encoding="utf-8",
            )
            (w32 / "wrappedsdl2_private.h").write_text(
                "GOM(SDL_PeepEvents, iEEpiuuu)\n",
                encoding="utf-8",
            )

            res = audit_wrapper_arity(repo, bits=32)
            self.assertEqual(res.checked_count, 1)
            self.assertEqual(res.mismatches, [])

    def test_if0_dead_blocks_and_void_ptr_emu_are_handled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            w64 = repo / "src" / "wrapped"
            w64.mkdir(parents=True)
            (w64 / "wrappeddemo.c").write_text(
                "EXPORT int my_vasprintf(x64emu_t* emu, char** buff, void* fmt, void* b) { return 0; }\n"
                "#if 0\n"
                "EXPORT int my_vasprintf(x64emu_t* emu, void* s, void* f, void* b, void* v) { return 0; }\n"
                "#endif\n"
                "EXPORT void* my_xmlReaderForIO(void *emu, void *a, void *b) { return a; }\n",
                encoding="utf-8",
            )
            (w64 / "wrappeddemo_private.h").write_text(
                "GOWM(vasprintf, iFEppA)\n"
                "GOM(xmlReaderForIO, pFEpp)\n",
                encoding="utf-8",
            )

            res = audit_wrapper_arity(repo, bits=64)
            self.assertEqual(res.checked_count, 2)
            self.assertEqual(res.mismatches, [])

    def test_variadic_emu_mismatch_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            w64 = repo / "src" / "wrapped"
            w64.mkdir(parents=True)
            (w64 / "wrappedgstgl.c").write_text(
                "EXPORT void my_gst_gl_insert_debug_marker(x64emu_t* emu, void* ctx, void* fmt, uintptr_t* b) {}\n"
                "EXPORT void my_good_var(x64emu_t* emu, void* fmt, uintptr_t* b) {}\n",
                encoding="utf-8",
            )
            (w64 / "wrappedgstgl_private.h").write_text(
                "GOM(gst_gl_insert_debug_marker, vFppV)\n"
                "GOM(good_var, vFEpV)\n",
                encoding="utf-8",
            )

            res = audit_wrapper_arity(repo, bits=64)
            self.assertEqual(res.skipped_variadic, 2)
            self.assertEqual(len(res.mismatches), 1)
            m = res.mismatches[0]
            self.assertEqual(m.symbol, "gst_gl_insert_debug_marker")
            self.assertEqual(m.severity, "critical")
            self.assertFalse(m.c_is_variadic)
            self.assertIn("Variadic x64emu_t* first-arg mismatch", m.reason)


if __name__ == "__main__":
    unittest.main()
