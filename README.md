# box64-wrapper-diff

Pure-Python ELF shared-library (`.so`) symbol differ and `wrapperhelper` stub generator for [Box64](https://github.com/ptitSeb/box64)'s `src/wrapped/wrapped*_private.h` and `src/wrapped32/wrapped*_private.h` headers.

Zero third-party dependencies (Python 3.10+ stdlib only—no `readelf`, `nm`, or `pyelftools` required) and **read-only by default**.

> **Context:** Built as a standalone companion tool following the discussion in [ptitSeb/box64#4947](https://github.com/ptitSeb/box64/issues/4947), complementing [box64-opcode-matrix](https://github.com/m1m1k4tz/box64-opcode-matrix) and [box64-dynarec-oracle](https://github.com/m1m1k4tz/box64-dynarec-oracle). Because Box64's `CONTRIBUTING.md` / `AGENTS.md` policy restricts upstream PRs to predominantly human-authored code, this AI-assisted implementation lives here as an external tool.

## Features

- **Pure-Python ELF32 & ELF64 `.dynsym` parser:**
  - Supports both 64-bit (`src/wrapped/`) and 32-bit (`src/wrapped32/`) shared libraries (little- and big-endian).
  - Extracts defined (`shndx != UND/ABS`), exported (`GLOBAL`, `WEAK`, `GNU_UNIQUE`), default/protected `FUNC`, `IFUNC`, `OBJECT`, and `TLS` symbols.
  - Parses GNU symbol versioning (`.gnu.version` + `.gnu.version_d`): strips default version tags (`sym@@VER` → `sym`) and skips non-default compatibility versions (`sym@VER`) by default, with `--include-versions` to opt in.
  - Filters linker/CRT boilerplate (`_init`, `_fini`, `_edata`, `_end`, `__bss_start`, etc.) by default (`--include-boilerplate` to include).
- **Box64 `wrapped*_private.h` parser, static linter & non-destructive merger:**
  - Recognizes all 16 Box64 wrapper macros (`GO`, `GO2`, `GOD`, `GOM`, `GOS`, `GOSM`, `GOW`, `GOW2`, `GOWD`, `GOWM`, `GOWS`, `GOWSM`, `DATA`, `DATAB`, `DATAM`, `DATAR`, `DATAV`) and `//%S` custom struct declarations.
  - Tracks `#if`/`#ifdef`/`#ifndef`/`#elif`/`#else`/`#endif` branch conditions on every entry.
  - Separates **active**, **already-commented** (`//GO(...)`), and **truly missing** exports so commented entries are never duplicated.
  - Flags `func` vs `data` kind mismatches (and optionally `GLOBAL` vs `WEAK` binding mismatches).
  - **`lint`**: statically checks Box64/Box32 signature letters, calling-convention codes (`F`/`W` vs `E`/`F`), `GOS`/`GOWS` hidden-`sret` pointer arity hazards (e.g., `pEEpBp_` vs `pEEppBp_`), raw `GO`/`GOW` page-size-sensitive wrappers (`madvise`/`posix_madvise`/`mmap`/`mprotect`/`munmap`/`mremap` 16K/64K hazards), duplicate active entries, and `#ifdef` partial branch coverage.
  - **`parity`**: compares `src/wrapped/*_private.h` against `src/wrapped32/*_private.h` to surface 64-bit wrappers missing or commented-only in Box32.
  - **`check-arity`**: cross-checks `wrapped*_private.h` `GOM`/`GOS`/`GO2` signature arities and `x64emu_t*` first-argument conventions directly against the actual `my_*/my32_*` (and `#define ALTMY`) C function definitions in `wrapped*.c`.
- **Direct `wrapperhelper` stub compatibility:**
  - Maps ELF symbol types and bindings to exact `wrapperhelper` request syntax:
    - `FUNC` / `IFUNC` (`GLOBAL`) → `//GO(sym, `
    - `FUNC` / `IFUNC` (`WEAK`) → `//GOW(sym, `
    - `OBJECT` / `TLS` (`GLOBAL`) → `//DATA(sym, `
    - `OBJECT` / `TLS` (`WEAK`) → `//DATAV(sym, `
  - `merge` inserts missing stubs into a copy of `_private.h` (sorted alphabetically at top-level preprocessor depth, or appended at EOF) ready to pass into `wrapperhelper/bin/wrapperhelper`.

## Quick Start

```bash
# 1. Diff a host .so against Box64's wrapped*_private.h
./scripts/box64_wrapper_diff.py diff /lib/x86_64-linux-gnu/libz.so.1 /path/to/box64/src/wrapped/wrappedlibz_private.h

# 2. Machine-readable JSON diff (including commented & stale entries)
./scripts/box64_wrapper_diff.py diff /lib/x86_64-linux-gnu/libz.so.1 /path/to/box64/src/wrapped/wrappedlibz_private.h --format json

# 3. Emit only the missing wrapperhelper request stubs
./scripts/box64_wrapper_diff.py stubs /lib/x86_64-linux-gnu/libz.so.1 /path/to/box64/src/wrapped/wrappedlibz_private.h

# 4. Merge missing stubs into a temporary copy and feed into Box64's wrapperhelper
./scripts/box64_wrapper_diff.py merge /lib/x86_64-linux-gnu/libz.so.1 /path/to/box64/src/wrapped/wrappedlibz_private.h -o /tmp/wrappedlibz_private.h
/path/to/box64/wrapperhelper/bin/wrapperhelper support.h /tmp/wrappedlibz_private.h /tmp/wrappedlibz_solved.h

# 5. Inspect all exported symbols of a brand-new .so (or emit stubs for all of them)
./scripts/box64_wrapper_diff.py inspect /lib/x86_64-linux-gnu/libz.so.1 --format stubs

# 6. Auto-triage a crashed Box64 stderr log (resolves host .so + wrapped*_private.h automatically)
./scripts/box64_wrapper_diff.py from-log crash.log --box64-repo /path/to/box64 --format json
# Or via diff --from-log:
./scripts/box64_wrapper_diff.py diff --from-log crash.log --box64-repo /path/to/box64 --format json

# 7. Lint a wrapped*_private.h header for signature, sret arity, and #ifdef branch issues
./scripts/box64_wrapper_diff.py lint /path/to/box64/src/wrapped32/wrappedlibc_private.h

# 8. Audit 64-bit vs 32-bit Box32 wrapper parity across the repo (or for one library)
./scripts/box64_wrapper_diff.py parity --box64-repo /path/to/box64 --lib wrappedlibc

# 9. Cross-check wrapped*_private.h GOM/GOS/GO2 arities against my32_*/my_* C definitions
./scripts/box64_wrapper_diff.py check-arity --box64-repo /path/to/box64 --bits 32 --critical-only
```

Or install as a CLI command:

```bash
pip install -e .
box64-wrapper-diff --help
```

## Example Output

```text
ELF: /lib/x86_64-linux-gnu/libz.so.1 [ELF64 little-endian x86_64] (SONAME: libz.so.1)
Header: /path/to/box64/src/wrapped/wrappedlibz_private.h
Summary: 88 exported | 82 wrapped | 3 commented | 3 missing | 0 stale-active

Missing from private header (3):
  crc32_combine_gen                        FUNC   GLOBAL [@@ZLIB_1.2.12]  ->  //GO(crc32_combine_gen, 
  crc32_combine_gen64                      FUNC   GLOBAL [@@ZLIB_1.2.12]  ->  //GO(crc32_combine_gen64, 
  crc32_combine_op                         FUNC   GLOBAL [@@ZLIB_1.2.12]  ->  //GO(crc32_combine_op, 
```

## Use Cases for Maintainers

### General
- **Triage "Symbol not found" reports straight from a user log**: Run `from-log crash.log --box64-repo /path/to/box64` to automatically map missing symbols to the host `.so`, locate the matching `wrapped*_private.h`, and see whether each symbol is truly missing or already commented out (`//GO`).
- **Keep wrappers current after distro library bumps**: Run `diff /lib/x86_64-linux-gnu/libfoo.so.N .../wrappedlibfoo_private.h` after glibc, SDL, Vulkan, GTK, or OpenSSL upgrades to spot newly exported symbols, stale entries, and `func` vs. `data` or `GLOBAL` vs. `WEAK` mismatches.
- **Bootstrap new library wrappers without `readelf`/`nm`**: Run `inspect libfoo.so --format stubs` on a brand-new `.so` (ELF32 or ELF64) or `merge` into a `/tmp/` header copy to feed directly into `wrapperhelper/bin/wrapperhelper`.
- **Avoid duplicate or broken versioned entries**: GNU symbol versioning (`sym@@VER` default vs. `sym@VER` compat) and CRT boilerplate filtering keep generated stubs clean and safe to review.

### 32-bit (Box32) Specific
- **Auto-route `PltResolver32:` / Box32 logs to `src/wrapped32/`**: Run `from-log crash.log --box64-repo /path/to/box64 --bits 32` to map missing 32-bit symbols to the matching `src/wrapped32/wrapped*_private.h` header instead of the 64-bit `src/wrapped/` copy.
- **Catch Box32 `sret` and `#ifdef` wrapper regressions statically**: Run `lint .../src/wrapped32/wrappedlibc_private.h` to verify signature letters, `GOS`/`GOWS` hidden-`sret` pointer arity (e.g. `pEEpBp_` vs `pEEppBp_`), and `#ifdef HAVE_LD80BITS` branch symmetry.
- **Audit 64-vs-32 coverage parity**: Run `parity --box64-repo /path/to/box64` to list symbols active in `src/wrapped/` that are missing or commented-only in `src/wrapped32/`.
- **Stage `wrapperhelper -32` stubs out-of-tree**: Use `merge` against a 32-bit `.so` (ELF32) and `src/wrapped32/wrapped*_private.h` to write clean stub requests into `/tmp/` without touching your Box64 checkout (or let `box64-triage wrapper-flow --bits 32` run `wrapperhelper -32` and flag 32-to-64 ABI-sensitive signatures automatically).

### RISC-V (RV64) / LA64 / PPC64LE Specific
- **Native multiarch `ldconfig` & search paths**: Automatically resolves host `.so` files on `riscv64-linux-gnu`, `loongarch64-linux-gnu`, and `powerpc64le-linux-gnu` as well as `x86_64` and `aarch64`.
- **Check both 64-bit and 32-bit wrapper parity for RV64 distros**: Pure-Python ELF32 + ELF64 parsing runs identically on an `x86_64` workstation or RISC-V host—no cross-binutils required—to compare RV64 system libraries against `src/wrapped/` and `src/wrapped32/`.
- **Rule out wrapper gaps before debugging RV64 DynaRec**: On RV64 bring-up and game reports, run `from-log` first to quickly confirm a crash isn't simply a missing export in the distro's RISC-V `.so` before spending time under `qemu-riscv64` or a physical board.

## Running Tests

```bash
# Unit tests (standalone, including synthetic ELF32 & ELF64 fixtures)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Include live validation against a local Box64 checkout
BOX64_REPO=/path/to/box64 PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
