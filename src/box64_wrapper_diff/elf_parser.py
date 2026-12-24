# SPDX-License-Identifier: MIT
"""Pure-Python ELF32/ELF64 .dynsym and GNU symbol-versioning parser."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERSYM = 0x6FFFFFFF

DT_NULL = 0
DT_SONAME = 14

SHN_UNDEF = 0
SHN_ABS = 0xFFF1

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2
STB_GNU_UNIQUE = 10

STT_OBJECT = 1
STT_FUNC = 2
STT_TLS = 6
STT_GNU_IFUNC = 10

STV_DEFAULT = 0
STV_INTERNAL = 1
STV_HIDDEN = 2
STV_PROTECTED = 3

VER_FLG_BASE = 0x1
VERSYM_HIDDEN = 0x8000
VERSYM_INDEX_MASK = 0x7FFF

ELF_MACHINES = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
    258: "loongarch",
    21: "ppc64",
}

BINDING_NAMES = {
    STB_GLOBAL: "GLOBAL",
    STB_WEAK: "WEAK",
    STB_GNU_UNIQUE: "UNIQUE",
}

TYPE_NAMES = {
    STT_OBJECT: "OBJECT",
    STT_FUNC: "FUNC",
    STT_TLS: "TLS",
    STT_GNU_IFUNC: "IFUNC",
}

DEFAULT_BOILERPLATE_SYMBOLS = frozenset(
    {
        "_init",
        "_fini",
        "_edata",
        "_end",
        "__bss_start",
        "__data_start",
        "_IO_stdin_used",
        "__gmon_start__",
        "_ITM_registerTMCloneTable",
        "_ITM_deregisterTMCloneTable",
    }
)


class ElfError(ValueError):
    """Raised when an input file cannot be parsed as a valid ELF binary."""


@dataclass(frozen=True)
class ElfSymbol:
    """Single exported symbol extracted from an ELF .dynsym table."""

    name: str
    key: str
    kind: str  # "func" or "data"
    elf_type: str  # "FUNC", "IFUNC", "OBJECT", "TLS"
    binding: str  # "GLOBAL", "WEAK", "UNIQUE"
    size: int
    version: str | None = None
    is_default_version: bool = True

    @property
    def is_weak(self) -> bool:
        return self.binding == "WEAK"

    def to_wrapperhelper_stub(self) -> str:
        """Return a commented request stub accepted by Box64's wrapperhelper."""
        if self.kind == "func":
            macro = "GOW" if self.is_weak else "GO"
            return f"//{macro}({self.key}, "
        macro = "DATAV" if self.is_weak else "DATA"
        return f"//{macro}({self.key}, "

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "key": self.key,
            "kind": self.kind,
            "elf_type": self.elf_type,
            "binding": self.binding,
            "size": self.size,
            "version": self.version,
            "is_default_version": self.is_default_version,
            "stub": self.to_wrapperhelper_stub(),
        }


@dataclass(frozen=True)
class ElfInfo:
    """Parsed metadata and exported symbols for an ELF shared library."""

    path: str
    elf_class: int  # 32 or 64
    endian: str  # "little" or "big"
    machine: str
    soname: str | None
    symbols: list[ElfSymbol]


@dataclass(frozen=True)
class _SectionHeader:
    sh_name: int
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _parse_section_headers(
    data: bytes, endian: str, is_64: bool, shoff: int, shentsize: int, shnum: int
) -> list[_SectionHeader]:
    if shoff == 0:
        return []
    fmt = f"{endian}IIQQQQIIQQ" if is_64 else f"{endian}IIIIIIIIII"
    min_size = struct.calcsize(fmt)
    if shentsize < min_size:
        raise ElfError(f"Invalid section header entry size: {shentsize}")

    def read_one(index: int) -> _SectionHeader:
        pos = shoff + index * shentsize
        if pos + min_size > len(data):
            raise ElfError(f"Section header {index} extends past EOF")
        return _SectionHeader(*struct.unpack_from(fmt, data, pos))

    if shnum == 0:
        first = read_one(0)
        shnum = first.sh_size

    return [read_one(i) for i in range(shnum)]


def _parse_verdefs(
    data: bytes, endian: str, verdef_sec: _SectionHeader, strtab: bytes
) -> dict[int, str]:
    verdefs: dict[int, str] = {}
    base = verdef_sec.sh_offset
    end = base + verdef_sec.sh_size
    if end > len(data):
        raise ElfError("SHT_GNU_verdef extends past EOF")

    vd_fmt = f"{endian}HHHHIII"
    vd_size = struct.calcsize(vd_fmt)
    aux_fmt = f"{endian}II"
    aux_size = struct.calcsize(aux_fmt)

    offset = 0
    seen_offsets: set[int] = set()
    max_entries = verdef_sec.sh_info if verdef_sec.sh_info > 0 else 65535
    for _ in range(max_entries):
        if offset in seen_offsets or base + offset + vd_size > end:
            break
        seen_offsets.add(offset)
        vd_ver, vd_flags, vd_ndx, vd_cnt, _vd_hash, vd_aux, vd_next = struct.unpack_from(
            vd_fmt, data, base + offset
        )
        if vd_ver != 1:
            break
        if (vd_flags & VER_FLG_BASE) == 0 and vd_cnt >= 1:
            aux_pos = base + offset + vd_aux
            if aux_pos + aux_size <= end:
                vda_name, _vda_next = struct.unpack_from(aux_fmt, data, aux_pos)
                ver_name = _read_cstr(strtab, vda_name)
                if ver_name:
                    verdefs[vd_ndx] = ver_name
        if vd_next == 0:
            break
        offset += vd_next

    return verdefs


def _parse_soname(
    data: bytes, endian: str, is_64: bool, sections: list[_SectionHeader]
) -> str | None:
    dyn_sec = next((s for s in sections if s.sh_type == SHT_DYNAMIC), None)
    if dyn_sec is None or dyn_sec.sh_link >= len(sections):
        return None
    str_sec = sections[dyn_sec.sh_link]
    strtab = data[str_sec.sh_offset : str_sec.sh_offset + str_sec.sh_size]
    dyn_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
    entsize = dyn_sec.sh_entsize or struct.calcsize(dyn_fmt)
    if entsize < struct.calcsize(dyn_fmt):
        return None
    end = min(len(data), dyn_sec.sh_offset + dyn_sec.sh_size)
    pos = dyn_sec.sh_offset
    while pos + struct.calcsize(dyn_fmt) <= end:
        d_tag, d_val = struct.unpack_from(dyn_fmt, data, pos)
        if d_tag == DT_NULL:
            break
        if d_tag == DT_SONAME:
            return _read_cstr(strtab, d_val) or None
        pos += entsize
    return None


def parse_elf_symbols(
    path: str | Path,
    *,
    include_versions: bool = False,
    include_boilerplate: bool = False,
) -> ElfInfo:
    """Parse exported dynamic symbols from an ELF32 or ELF64 shared object."""
    elf_path = Path(path)
    data = elf_path.read_bytes()
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        raise ElfError(f"Not an ELF binary: {elf_path}")

    ei_class = data[4]
    if ei_class == ELFCLASS32:
        is_64 = False
    elif ei_class == ELFCLASS64:
        is_64 = True
    else:
        raise ElfError(f"Unsupported ELF class {ei_class} in {elf_path}")

    ei_data = data[5]
    if ei_data == ELFDATA2LSB:
        endian = "<"
        endian_name = "little"
    elif ei_data == ELFDATA2MSB:
        endian = ">"
        endian_name = "big"
    else:
        raise ElfError(f"Unsupported ELF endianness {ei_data} in {elf_path}")

    if is_64:
        if len(data) < 64:
            raise ElfError(f"Truncated ELF64 header: {elf_path}")
        (
            _e_type,
            e_machine,
            _e_version,
            _e_entry,
            _e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            _e_phentsize,
            _e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
    else:
        (
            _e_type,
            e_machine,
            _e_version,
            _e_entry,
            _e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            _e_phentsize,
            _e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)

    sections = _parse_section_headers(data, endian, is_64, e_shoff, e_shentsize, e_shnum)
    soname = _parse_soname(data, endian, is_64, sections)
    machine = ELF_MACHINES.get(e_machine, f"machine-{e_machine}")

    dynsym_sec = next((s for s in sections if s.sh_type == SHT_DYNSYM), None)
    if dynsym_sec is None:
        return ElfInfo(
            path=str(elf_path),
            elf_class=64 if is_64 else 32,
            endian=endian_name,
            machine=machine,
            soname=soname,
            symbols=[],
        )

    if dynsym_sec.sh_link >= len(sections):
        raise ElfError(f"Invalid .dynsym sh_link {dynsym_sec.sh_link} in {elf_path}")
    dynstr_sec = sections[dynsym_sec.sh_link]
    dynstr = data[dynstr_sec.sh_offset : dynstr_sec.sh_offset + dynstr_sec.sh_size]

    sym_fmt = f"{endian}IBBHQQ" if is_64 else f"{endian}IIIBBH"
    sym_min_size = struct.calcsize(sym_fmt)
    sym_entsize = dynsym_sec.sh_entsize or sym_min_size
    if sym_entsize < sym_min_size:
        raise ElfError(f"Invalid .dynsym entry size {sym_entsize} in {elf_path}")
    sym_count = dynsym_sec.sh_size // sym_entsize

    versym_sec = next((s for s in sections if s.sh_type == SHT_GNU_VERSYM), None)
    versyms: list[int] | None = None
    if versym_sec is not None and versym_sec.sh_offset + sym_count * 2 <= len(data):
        versyms = list(struct.unpack_from(f"{endian}{sym_count}H", data, versym_sec.sh_offset))

    verdef_sec = next((s for s in sections if s.sh_type == SHT_GNU_VERDEF), None)
    verdefs: dict[int, str] = {}
    if verdef_sec is not None and verdef_sec.sh_link < len(sections):
        vstr_sec = sections[verdef_sec.sh_link]
        vstrtab = data[vstr_sec.sh_offset : vstr_sec.sh_offset + vstr_sec.sh_size]
        verdefs = _parse_verdefs(data, endian, verdef_sec, vstrtab)

    symbols_by_key: dict[str, ElfSymbol] = {}
    for idx in range(sym_count):
        pos = dynsym_sec.sh_offset + idx * sym_entsize
        if pos + sym_min_size > len(data):
            break
        if is_64:
            st_name, st_info, st_other, st_shndx, _st_value, st_size = struct.unpack_from(
                sym_fmt, data, pos
            )
        else:
            st_name, _st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                sym_fmt, data, pos
            )

        if st_shndx in (SHN_UNDEF, SHN_ABS):
            continue

        bind = st_info >> 4
        stype = st_info & 0xF
        vis = st_other & 0x3

        if bind not in BINDING_NAMES:
            continue
        if stype not in TYPE_NAMES:
            continue
        if vis not in (STV_DEFAULT, STV_PROTECTED):
            continue

        name = _read_cstr(dynstr, st_name)
        if not name:
            continue
        if not include_boilerplate and name in DEFAULT_BOILERPLATE_SYMBOLS:
            continue

        version: str | None = None
        is_default_version = True
        if versyms is not None:
            raw_ver = versyms[idx]
            ver_idx = raw_ver & VERSYM_INDEX_MASK
            is_hidden = bool(raw_ver & VERSYM_HIDDEN)
            if ver_idx >= 2 and ver_idx in verdefs:
                version = verdefs[ver_idx]
                is_default_version = not is_hidden

        if version is not None and not is_default_version:
            if not include_versions:
                continue
            key = f"{name}@{version}"
        else:
            key = name

        kind = "func" if stype in (STT_FUNC, STT_GNU_IFUNC) else "data"
        sym = ElfSymbol(
            name=name,
            key=key,
            kind=kind,
            elf_type=TYPE_NAMES[stype],
            binding=BINDING_NAMES[bind],
            size=st_size,
            version=version,
            is_default_version=is_default_version,
        )

        # Prefer default/global entry if a key somehow appears twice.
        existing = symbols_by_key.get(key)
        if existing is None or (existing.is_weak and not sym.is_weak):
            symbols_by_key[key] = sym

    symbols = sorted(symbols_by_key.values(), key=lambda s: (s.key.lower(), s.key))
    return ElfInfo(
        path=str(elf_path),
        elf_class=64 if is_64 else 32,
        endian=endian_name,
        machine=machine,
        soname=soname,
        symbols=symbols,
    )
