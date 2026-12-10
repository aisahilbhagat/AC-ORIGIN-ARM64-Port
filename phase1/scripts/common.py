"""Shared PE32+ helpers for the AC Origins Phase 1 static analysis.

Read-only: every helper opens target files with 'rb' and never writes to them.
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import hashlib
import math
import os
import struct
from collections import Counter
from typing import Optional

import pefile

IMAGE_BASE_DEFAULT = 0x140000000


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def entropy(data: bytes) -> float:
    """Shannon entropy, vectorized with numpy when available (76 MB images)."""
    n = len(data)
    if not n:
        return 0.0
    try:
        import numpy as np
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        probs = counts[counts > 0].astype(np.float64) / n
        return round(float(-(probs * np.log2(probs)).sum()), 6)
    except Exception:
        counts = Counter(data)
        return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 6)


SECTION_CHARACTERISTICS = [
    (0x00000020, "CNT_CODE"),
    (0x00000040, "CNT_INITIALIZED_DATA"),
    (0x00000080, "CNT_UNINITIALIZED_DATA"),
    (0x00000200, "LNK_INFO"),
    (0x00000800, "LNK_REMOVE"),
    (0x00001000, "LNK_COMDAT"),
    (0x00008000, "GPREL"),
    (0x00020000, "MEM_PURGEABLE"),
    (0x00040000, "MEM_LOCKED"),
    (0x00080000, "MEM_PRELOAD"),
    (0x00100000, "ALIGN_1BYTES"),
    (0x00200000, "ALIGN_2BYTES"),
    (0x00300000, "ALIGN_4BYTES"),
    (0x00400000, "ALIGN_8BYTES"),
    (0x00500000, "ALIGN_16BYTES"),
    (0x00600000, "ALIGN_32BYTES"),
    (0x00700000, "ALIGN_64BYTES"),
    (0x00800000, "ALIGN_128BYTES"),
    (0x00900000, "ALIGN_256BYTES"),
    (0x00A00000, "ALIGN_512BYTES"),
    (0x00B00000, "ALIGN_1024BYTES"),
    (0x00C00000, "ALIGN_2048BYTES"),
    (0x00D00000, "ALIGN_4096BYTES"),
    (0x00E00000, "ALIGN_8192BYTES"),
    (0x01000000, "LNK_NRELOC_OVFL"),
    (0x02000000, "MEM_DISCARDABLE"),
    (0x04000000, "MEM_NOT_CACHED"),
    (0x08000000, "MEM_NOT_PAGED"),
    (0x10000000, "MEM_SHARED"),
    (0x20000000, "MEM_EXECUTE"),
    (0x40000000, "MEM_READ"),
    (0x80000000, "MEM_WRITE"),
]

DLL_CHARACTERISTICS = [
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
]

SUBSYSTEMS = {
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

MACHINES = {
    0x014C: "I386",
    0x8664: "AMD64",
    0xAA64: "ARM64",
    0x01C4: "ARMNT",
    0x0200: "IA64",
}

DATA_DIRECTORY_NAMES = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
    "DEBUG", "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
    "IAT", "DELAY_IMPORT", "CLR_RUNTIME_HEADER", "RESERVED",
]


class PEFile:
    """Read-only PE image with fast RVA access and pefile parsed directories."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self.pe = pefile.PE(data=self.data, fast_load=True)
        # Parse the directories we need. Ignore unsupported/malformed entries.
        dirs = []
        for name in ("IMPORT", "DELAY_IMPORT", "EXPORT", "RESOURCE", "DEBUG",
                     "TLS", "LOAD_CONFIG", "EXCEPTION", "BASERELOC", "SECURITY"):
            key = "IMAGE_DIRECTORY_ENTRY_" + name
            if key in pefile.DIRECTORY_ENTRY:
                dirs.append(pefile.DIRECTORY_ENTRY[key])
        try:
            self.pe.parse_data_directories(directories=dirs)
        except Exception:
            # Keep whatever was parsed; the caller records parse warnings.
            pass
        self.image_base = int(self.pe.OPTIONAL_HEADER.ImageBase)
        self.sections = []
        for s in self.pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
            self.sections.append({
                "name": name,
                "virtual_address": int(s.VirtualAddress),
                "virtual_size": int(s.Misc_VirtualSize),
                "raw_pointer": int(s.PointerToRawData),
                "raw_size": int(s.SizeOfRawData),
                "characteristics": int(s.Characteristics),
                "entropy": entropy(self.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]),
            })
        self._section_by_va = sorted(self.sections, key=lambda x: x["virtual_address"])

    # ---------- RVA / VA helpers ----------
    def section_for_rva(self, rva: int):
        for s in self._section_by_va:
            span = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= rva < s["virtual_address"] + span:
                return s
        return None

    def in_section(self, rva: int, name: str) -> bool:
        s = self.section_for_rva(rva)
        return bool(s and s["name"].lower() == name.lower())

    def rva_to_off(self, rva: int, size: int = 1) -> Optional[int]:
        s = self.section_for_rva(rva)
        if not s:
            return None
        delta = rva - s["virtual_address"]
        if delta + size > s["raw_size"]:
            return None
        return s["raw_pointer"] + delta

    def read_rva(self, rva: int, size: int) -> bytes:
        out = bytearray()
        remaining = size
        cur = rva
        while remaining > 0:
            s = self.section_for_rva(cur)
            if not s:
                out.extend(b"\x00" * remaining)
                break
            delta = cur - s["virtual_address"]
            avail_raw = max(0, s["raw_size"] - delta)
            if avail_raw <= 0:
                # Virtual-only tail is zero-filled.
                span = max(0, max(s["virtual_size"], s["raw_size"]) - delta)
                take = min(remaining, span if span else remaining)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            take = min(remaining, avail_raw)
            off = s["raw_pointer"] + delta
            out.extend(self.data[off:off + take])
            cur += take
            remaining -= take
        return bytes(out)

    def read_u8(self, rva: int) -> int:
        return self.read_rva(rva, 1)[0]

    def read_u16(self, rva: int) -> int:
        return struct.unpack("<H", self.read_rva(rva, 2))[0]

    def read_u32(self, rva: int) -> int:
        return struct.unpack("<I", self.read_rva(rva, 4))[0]

    def read_i32(self, rva: int) -> int:
        return struct.unpack("<i", self.read_rva(rva, 4))[0]

    def read_u64(self, rva: int) -> int:
        return struct.unpack("<Q", self.read_rva(rva, 8))[0]

    def read_cstr(self, rva: int, max_len: int = 4096) -> str:
        raw = self.read_rva(rva, max_len)
        z = raw.find(b"\x00")
        if z >= 0:
            raw = raw[:z]
        return raw.decode("utf-8", "replace")

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def entry_rva(self) -> int:
        return int(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)

    @property
    def size_of_image(self) -> int:
        return int(self.pe.OPTIONAL_HEADER.SizeOfImage)

    @property
    def checksum(self) -> int:
        return int(self.pe.OPTIONAL_HEADER.CheckSum)

    @property
    def timestamp(self) -> int:
        return int(self.pe.FILE_HEADER.TimeDateStamp)


def _flags(value: int, table) -> list[str]:
    return [name for bit, name in table if value & bit]


def parse_pe(path: str) -> dict:
    """Extract PE32+ header metadata, sections, imports, exports and directories."""
    p = PEFile(path)
    pe = p.pe
    oh = pe.OPTIONAL_HEADER
    fh = pe.FILE_HEADER

    data_directories = []
    for i, entry in enumerate(oh.DATA_DIRECTORY[:16]):
        data_directories.append({
            "index": i,
            "name": DATA_DIRECTORY_NAMES[i] if i < len(DATA_DIRECTORY_NAMES) else f"DIR_{i}",
            "virtual_address": int(entry.VirtualAddress),
            "size": int(entry.Size),
        })

    sections = []
    for s in p.sections:
        sections.append({
            **s,
            "flags": _flags(s["characteristics"], SECTION_CHARACTERISTICS),
            "executable": bool(s["characteristics"] & 0x20000000),
            "writable": bool(s["characteristics"] & 0x80000000),
            "readable": bool(s["characteristics"] & 0x40000000),
        })

    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exp = pe.DIRECTORY_ENTRY_EXPORT
        for sym in exp.symbols:
            exports.append({
                "name": sym.name.decode("utf-8", "replace") if sym.name else None,
                "ordinal": int(sym.ordinal),
                "rva": int(sym.address),
                "forwarder": sym.forwarder.decode("utf-8", "replace") if sym.forwarder else None,
            })

    def _imports(attr: str, delay: bool = False):
        modules = []
        for dll in getattr(pe, attr, []) or []:
            name = dll.dll.decode("utf-8", "replace") if dll.dll else "<unknown>"
            entries = []
            for imp in getattr(dll, "imports", []) or []:
                va = int(getattr(imp, "address", 0) or 0)
                entries.append({
                    "name": imp.name.decode("utf-8", "replace") if imp.name else None,
                    "ordinal": int(imp.ordinal) if imp.ordinal is not None else None,
                    "hint": int(imp.hint) if getattr(imp, "hint", None) is not None else None,
                    "iat_va": va,
                    "iat_rva": va - p.image_base if va >= p.image_base else va,
                    "delay_load": delay,
                })
            modules.append({"module": name, "imports": entries})
        return modules

    imports = _imports("DIRECTORY_ENTRY_IMPORT", False)
    delay_imports = _imports("DIRECTORY_ENTRY_DELAY_IMPORT", True)

    resources = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        def walk(entries, prefix=""):
            for e in entries:
                nm = e.name.decode("utf-8", "replace") if getattr(e, "name", None) else (
                    f"ID_{e.id}" if getattr(e, "id", None) is not None else "?")
                path = f"{prefix}/{nm}" if prefix else nm
                if hasattr(e, "directory"):
                    walk(e.directory.entries, path)
                else:
                    resources.append({
                        "path": path,
                        "type_id": getattr(e, "id", None),
                        "size": int(getattr(e, "data", None).struct.Size) if getattr(e, "data", None) else None,
                        "rva": int(getattr(e, "data", None).struct.OffsetToData) if getattr(e, "data", None) else None,
                    })
        try:
            walk(pe.DIRECTORY_ENTRY_RESOURCE.entries)
        except Exception:
            pass

    debug = []
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for d in pe.DIRECTORY_ENTRY_DEBUG:
            entry = {
                "type": int(d.struct.Type),
                "size_of_data": int(d.struct.SizeOfData),
                "address_of_raw_data": int(d.struct.AddressOfRawData),
                "pointer_to_raw_data": int(d.struct.PointerToRawData),
                "characteristics": int(d.struct.Characteristics),
            }
            if d.entry is not None:
                for attr in ("PdbFileName", "Guid", "Age"):
                    if hasattr(d.entry, attr):
                        v = getattr(d.entry, attr)
                        if isinstance(v, bytes):
                            v = v.decode("utf-8", "replace")
                        entry[attr] = v
            debug.append(entry)

    tls = None
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        t = pe.DIRECTORY_ENTRY_TLS.struct
        tls = {
            "start_address_of_raw_data": int(t.StartAddressOfRawData),
            "end_address_of_raw_data": int(t.EndAddressOfRawData),
            "address_of_index": int(t.AddressOfIndex),
            "address_of_callbacks": int(t.AddressOfCallBacks),
            "size_of_zero_fill": int(t.SizeOfZeroFill),
            "characteristics": int(t.Characteristics),
        }

    load_config = None
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG") and getattr(pe.DIRECTORY_ENTRY_LOAD_CONFIG, "struct", None):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        fields = {}
        for attr in (
            "Size", "TimeDateStamp", "MajorVersion", "MinorVersion", "GlobalFlagsClear",
            "GlobalFlagsSet", "CriticalSectionDefaultTimeout", "DeCommitFreeBlockThreshold",
            "DeCommitTotalFreeThreshold", "LockPrefixTable", "MaximumAllocationSize",
            "VirtualMemoryThreshold", "ProcessHeapFlags", "ProcessAffinityMask",
            "CSDVersion", "DependentLoadFlags", "EditList", "SecurityCookie",
            "SEHandlerTable", "SEHandlerCount", "GuardCFCheckFunctionPointer",
            "GuardCFDispatchFunctionPointer", "GuardCFFunctionTable", "GuardCFFunctionCount",
            "GuardFlags", "CodeIntegrity", "GuardAddressTakenIatEntryTable",
            "GuardAddressTakenIatEntryCount", "GuardLongJumpTargetTable",
            "GuardLongJumpTargetCount", "DynamicValueRelocTable", "CHPEMetadataPointer",
            "GuardRFFailureRoutine", "GuardRFFailureRoutineFunctionPointer",
            "DynamicValueRelocTableOffset", "DynamicValueRelocTableSection",
            "GuardRFVerifyStackPointerFunctionPointer", "HotPatchTableOffset",
            "EnclaveConfigurationPointer", "VolatileMetadataPointer", "GuardEHContinuationTable",
            "GuardEHContinuationCount", "GuardXFGCheckFunctionPointer",
            "GuardXFGDispatchFunctionPointer", "GuardXFGTableDispatchFunctionPointer",
            "CastGuardOsDeterminedFailureMode", "GuardMemcpyFunctionPointer",
        ):
            if hasattr(lc, attr):
                v = getattr(lc, attr)
                fields[attr] = int(v) if isinstance(v, int) else str(v)
        load_config = fields

    # Guard CF table: entries are 4 or 8 bytes depending on GuardFlags bits 28-31.
    cfg_entries = []
    cfg_entry_size = 0
    if load_config and load_config.get("GuardCFFunctionTable") and load_config.get("GuardCFFunctionCount"):
        flags = int(load_config.get("GuardFlags", 0))
        cfg_entry_size = 4 + ((flags >> 28) & 0xF) * 4
        table_rva = int(load_config["GuardCFFunctionTable"]) - p.image_base
        count = int(load_config["GuardCFFunctionCount"])
        try:
            raw = p.read_rva(table_rva, count * cfg_entry_size)
            if cfg_entry_size == 4:
                cfg_entries = list(struct.unpack("<" + "I" * count, raw))
            elif cfg_entry_size == 8:
                cfg_entries = list(struct.unpack("<" + "Q" * count, raw))
        except Exception:
            cfg_entries = []

    rich = None
    try:
        rich_raw = pe.parse_rich_header()
        if rich_raw:
            rich = {
                "checksum": rich_raw.get("checksum"),
                "values": list(rich_raw.get("values", []))[:512],
                "dans_offset": rich_raw.get("DanS"),
            }
    except Exception:
        pass

    security = None
    sec_dir = data_directories[4]
    if sec_dir["virtual_address"] and sec_dir["size"]:
        security = {
            "file_offset": sec_dir["virtual_address"],
            "size": sec_dir["size"],
            "present": sec_dir["virtual_address"] + sec_dir["size"] <= p.size,
        }

    last_raw_end = max((s["raw_pointer"] + s["raw_size"] for s in sections), default=0)
    overlay_size = max(0, p.size - last_raw_end)

    return {
        "file_name": os.path.basename(path),
        "path": os.path.abspath(path),
        "size": p.size,
        "sha256": sha256_bytes(p.data),
        "file_entropy": entropy(p.data),
        "machine": MACHINES.get(int(fh.Machine), hex(int(fh.Machine))),
        "machine_raw": int(fh.Machine),
        "number_of_sections": int(fh.NumberOfSections),
        "timestamp": int(fh.TimeDateStamp),
        "timestamp_utc": _dt.datetime.fromtimestamp(int(fh.TimeDateStamp), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "characteristics": int(fh.Characteristics),
        "characteristics_flags": _flags(int(fh.Characteristics), [
            (0x0001, "RELOCS_STRIPPED"), (0x0002, "EXECUTABLE_IMAGE"),
            (0x0004, "LINE_NUMS_STRIPPED"), (0x0008, "LOCAL_SYMS_STRIPPED"),
            (0x0010, "AGGRESSIVE_WS_TRIM"), (0x0020, "LARGE_ADDRESS_AWARE"),
            (0x0080, "BYTES_REVERSED_LO"), (0x0100, "32BIT_MACHINE"),
            (0x0200, "DEBUG_STRIPPED"), (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
            (0x0800, "NET_RUN_FROM_SWAP"), (0x1000, "SYSTEM"), (0x2000, "DLL"),
            (0x4000, "UP_SYSTEM_ONLY"), (0x8000, "BYTES_REVERSED_HI"),
        ]),
        "optional_header": {
            "magic": hex(int(oh.Magic)),
            "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
            "size_of_code": int(getattr(oh, "SizeOfCode", 0)),
            "size_of_initialized_data": int(getattr(oh, "SizeOfInitializedData", 0)),
            "size_of_uninitialized_data": int(getattr(oh, "SizeOfUninitializedData", 0)),
            "address_of_entry_point": int(oh.AddressOfEntryPoint),
            "base_of_code": int(getattr(oh, "BaseOfCode", 0)),
            "base_of_data": int(getattr(oh, "BaseOfData", 0) or 0),
            "image_base": p.image_base,
            "section_alignment": int(oh.SectionAlignment),
            "file_alignment": int(oh.FileAlignment),
            "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
            "image_version": f"{oh.MajorImageVersion}.{oh.MinorImageVersion}",
            "subsystem_version": f"{oh.MajorSubsystemVersion}.{oh.MinorSubsystemVersion}",
            "win32_version_value": int(getattr(oh, "Win32VersionValue", 0) or 0),
            "size_of_image": int(oh.SizeOfImage),
            "size_of_headers": int(oh.SizeOfHeaders),
            "checksum": int(oh.CheckSum),
            "subsystem": SUBSYSTEMS.get(int(oh.Subsystem), hex(int(oh.Subsystem))),
            "subsystem_raw": int(oh.Subsystem),
            "dll_characteristics": int(oh.DllCharacteristics),
            "dll_characteristics_flags": _flags(int(oh.DllCharacteristics), DLL_CHARACTERISTICS),
            "size_of_stack_reserve": int(getattr(oh, "SizeOfStackReserve", 0)),
            "size_of_stack_commit": int(getattr(oh, "SizeOfStackCommit", 0)),
            "size_of_heap_reserve": int(getattr(oh, "SizeOfHeapReserve", 0)),
            "size_of_heap_commit": int(getattr(oh, "SizeOfHeapCommit", 0)),
            "loader_flags": int(getattr(oh, "LoaderFlags", 0)),
            "number_of_rva_and_sizes": int(getattr(oh, "NumberOfRvaAndSizes", 0)),
        },
        "data_directories": data_directories,
        "sections": sections,
        "exports": exports,
        "imports": imports,
        "delay_imports": delay_imports,
        "resources": resources[:4096],
        "resource_count": len(resources),
        "debug": debug,
        "tls": tls,
        "load_config": load_config,
        "cfg_function_table": {
            "entry_size": cfg_entry_size,
            "count": len(cfg_entries),
            "entries_sample": cfg_entries[:128],
        },
        "rich_header": rich,
        "security": security,
        "overlay_size": overlay_size,
        "exception_directory": data_directories[3],
        "relocation_directory": data_directories[5],
        "parse_warnings": [],
    }


def parse_exception_directory(path: str) -> list[dict]:
    """Fast .pdata RUNTIME_FUNCTION table reader (12-byte entries on x64)."""
    p = PEFile(path)
    pe = p.pe
    if not hasattr(pe, "DIRECTORY_ENTRY_EXCEPTION"):
        # pefile does not expose the raw table; use the data directory.
        pass
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    rva = int(dirs[3].VirtualAddress)
    size = int(dirs[3].Size)
    if not rva or size < 12:
        return []
    raw = p.read_rva(rva, size)
    count = size // 12
    out = []
    for i in range(count):
        begin, end, unwind = struct.unpack_from("<III", raw, i * 12)
        out.append({"begin_rva": begin, "end_rva": end, "unwind_info_rva": unwind})
    return out


# ---------------- MSVC demangling ----------------
_UNDNAME = None


def _undname_init():
    global _UNDNAME
    if _UNDNAME is not None:
        return _UNDNAME
    try:
        lib = ctypes.WinDLL("dbghelp.dll")
        fn = lib.UnDecorateSymbolName
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint, ctypes.c_uint]
        fn.restype = ctypes.c_uint
        _UNDNAME = (lib, fn)
    except Exception:
        _UNDNAME = (None, None)
    return _UNDNAME


def demangle_msvc(symbol: str) -> Optional[str]:
    """Best-effort MSVC demangle via dbghelp; None if unavailable."""
    lib, fn = _undname_init()
    if fn is None or not symbol:
        return None
    try:
        buf = ctypes.create_string_buffer(8192)
        flags = 0x00000000  # UNDNAME_COMPLETE
        n = fn(symbol.encode("utf-8", "replace"), buf, len(buf), flags)
        if n:
            return buf.value.decode("utf-8", "replace")
    except Exception:
        return None
    return None


def sanitize_ident(name: str) -> str:
    out = []
    for ch in name:
        if ch.isalnum() or ch == "_":
            out.append(ch)
        else:
            out.append("_")
    s = "".join(out)
    if not s or s[0].isdigit():
        s = "_" + s
    return s


def is_c_identifier(name: str) -> bool:
    if not name:
        return False
    if not (name[0].isalpha() or name[0] == "_"):
        return False
    return all(ch.isalnum() or ch == "_" for ch in name)
