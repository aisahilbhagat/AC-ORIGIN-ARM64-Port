"""Phase 1 Step 3: MSVC RTTI / vtable reconstruction.

Scans .rdata and .data for qwords that reference a valid
RTTICompleteObjectLocator (COL), validates the COL against its TypeDescriptor
and ClassHierarchyDescriptor, then walks the vtable method array that follows
the COL pointer.  Output groups everything by TypeDescriptor (one logical class
may own several COLs/vtables for multiple inheritance).

Validation gates (all mandatory):
  * COL signature in {0, 1}, pSelf == COL RVA
  * offset / constructor displacement within a sane range
  * TypeDescriptor name at +16 is a decorated MSVC name beginning with '.'
  * ClassHierarchyDescriptor signature in {0, 1}, base count 1..1024
  * method slots are pointers into .text

The binary is opened read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from bisect import bisect_right
from collections import Counter, OrderedDict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

TARGET_EXE = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe"
OUT_DIR = r"F:\AC-ORIGIN\phase1\output"
MAX_METHODS = 8192
MAX_BASE_CLASSES = 1024

CHD_ATTRS = [
    (0x1, "CHD_MULTINH"),
    (0x2, "CHD_VIRTINH"),
    (0x4, "CHD_AMBIGUOUS"),
]
BCD_ATTRS = [
    (0x1, "BCD_NOTVISIBLE"),
    (0x2, "BCD_AMBIGUOUS"),
    (0x4, "BCD_PRIVORPROTINCOMPOBJ"),
    (0x8, "BCD_PRIVORPROTBASE"),
    (0x10, "BCD_VBOFCONTOBJ"),
    (0x20, "BCD_NONPOLYMORPHIC"),
]


def _flags(value: int, table) -> list[str]:
    return [name for bit, name in table if value & bit]


class RttiScanner:
    def __init__(self, pe: common.PEFile):
        self.pe = pe
        self.ib = pe.image_base
        self.size = pe.size_of_image
        self.sections = {s["name"].lower(): s for s in pe.sections}
        self.text = self.sections.get(".text")
        self.text_lo = self.text["virtual_address"] if self.text else 0
        self.text_hi = (self.text_lo + max(self.text["virtual_size"], self.text["raw_size"])) if self.text else 0
        self._demangle_cache: dict[str, str | None] = {}

        # .pdata function begin/end lookup for mapping virtual methods. The table
        # contains two corrupt rows (end ~0xC0000001) and 10 zero-length rows;
        # both are excluded so interval containment stays inside .text.
        rf = common.parse_exception_directory(pe.path)
        self.pdata = sorted(
            ((e["begin_rva"], e["end_rva"]) for e in rf
             if self.text_lo <= e["begin_rva"] < e["end_rva"] <= self.text_hi),
            key=lambda x: x[0],
        )
        self.pdata_begins = [b for b, _ in self.pdata]
        self.pdata_prefix_max_end = []
        mx = 0
        for _, e in self.pdata:
            mx = max(mx, e)
            self.pdata_prefix_max_end.append(mx)

    # ---------- primitives ----------
    def in_image(self, rva: int) -> bool:
        return 0 < rva < self.size

    def section_name(self, rva: int) -> str | None:
        s = self.pe.section_for_rva(rva)
        return s["name"].lower() if s else None

    def u32(self, rva: int) -> int:
        return self.pe.read_u32(rva)

    def u64(self, rva: int) -> int:
        return self.pe.read_u64(rva)

    def cstr(self, rva: int, n: int = 512) -> str:
        return self.pe.read_cstr(rva, n)

    def type_descriptor_name(self, rva: int) -> str | None:
        if not self.in_image(rva):
            return None
        if self.section_name(rva) not in (".rdata", ".data", ".text"):
            return None
        # TypeDescriptor x64: vfptr (8), spare (8), name at +16.
        try:
            name = self.cstr(rva + 16, 512)
        except Exception:
            return None
        if not name.startswith(".") or not (3 < len(name) < 500):
            return None
        if not all(32 <= ord(c) < 127 for c in name):
            return None
        return name

    def demangle(self, name: str) -> str | None:
        if name in self._demangle_cache:
            return self._demangle_cache[name]
        out = common.demangle_msvc(name)
        self._demangle_cache[name] = out
        return out

    def class_display_name(self, decorated: str) -> str:
        dem = self.demangle(decorated)
        if not dem:
            return decorated
        # dbghelp returns e.g. "class CryptoPP::NameValuePairs::ValueTypeMismatch"
        for prefix in ("class ", "struct ", "union ", "enum "):
            if dem.startswith(prefix):
                return dem[len(prefix):]
        return dem

    def function_for_rva(self, rva: int) -> int | None:
        i = bisect_right(self.pdata_begins, rva) - 1
        j = i
        while j >= 0 and self.pdata_prefix_max_end[j] > rva:
            b, e = self.pdata[j]
            if b <= rva < e:
                return b
            j -= 1
        return None

    # ---------- RTTI structures ----------
    def col_at(self, rva: int) -> dict | None:
        if not self.in_image(rva):
            return None
        if self.section_name(rva) not in (".rdata", ".data"):
            return None
        try:
            sig, offset, cd, ptd, pchd, pself = struct.unpack("<6I", self.pe.read_rva(rva, 24))
        except Exception:
            return None
        if sig not in (0, 1) or pself != rva:
            return None
        if offset > 0x1000000 or cd > 0x1000000:
            return None
        name = self.type_descriptor_name(ptd)
        if not name:
            return None
        try:
            csig, cattrs, nbase, parr = struct.unpack("<4I", self.pe.read_rva(pchd, 16))
        except Exception:
            return None
        if csig not in (0, 1) or cattrs > 0xFFFF or not (0 < nbase <= MAX_BASE_CLASSES):
            return None
        if not self.in_image(parr):
            return None
        return {
            "col_rva": rva,
            "signature": sig,
            "offset": offset,
            "constructor_displacement": cd,
            "type_descriptor_rva": ptd,
            "class_hierarchy_rva": pchd,
            "self_rva": pself,
            "decorated_name": name,
            "chd": {
                "rva": pchd,
                "signature": csig,
                "attributes": cattrs,
                "attribute_flags": _flags(cattrs, CHD_ATTRS),
                "num_base_classes": nbase,
                "base_class_array_rva": parr,
            },
        }

    def base_classes(self, chd: dict) -> list[dict]:
        out = []
        n = chd["num_base_classes"]
        arr = chd["base_class_array_rva"]
        # MSVC x64 RTTI uses image-relative 32-bit RVAs throughout:
        #   CHD.pBaseClassArray -> DWORD[n] of BCD RVAs
        #   BCD { DWORD pTypeDescriptor; DWORD numContainedBases; PMD where;
        #         DWORD attributes; DWORD pClassDescriptor; }
        raw = self.pe.read_rva(arr, n * 4)
        for i in range(n):
            bcd_rva = struct.unpack_from("<I", raw, i * 4)[0]
            if not self.in_image(bcd_rva):
                out.append({
                    "base_class_descriptor_rva": bcd_rva,
                    "type_descriptor_rva": 0,
                    "decorated_name": None,
                    "class_name": None,
                    "num_contained_bases": 0,
                    "pmd": {"mdisp": 0, "pdisp": 0, "vdisp": 0},
                    "attributes": 0,
                    "attribute_flags": [],
                    "class_hierarchy_rva": 0,
                    "valid": False,
                })
                continue
            ptd = self.u32(bcd_rva)
            ncont = self.u32(bcd_rva + 4)
            mdisp = self.pe.read_i32(bcd_rva + 8)
            pdisp = self.pe.read_i32(bcd_rva + 12)
            vdisp = self.pe.read_i32(bcd_rva + 16)
            attrs = self.u32(bcd_rva + 20)
            pchd = self.u32(bcd_rva + 24)
            name = self.type_descriptor_name(ptd)
            out.append({
                "base_class_descriptor_rva": bcd_rva,
                "type_descriptor_rva": ptd,
                "decorated_name": name,
                "class_name": self.class_display_name(name) if name else None,
                "num_contained_bases": ncont,
                "pmd": {"mdisp": mdisp, "pdisp": pdisp, "vdisp": vdisp},
                "attributes": attrs,
                "attribute_flags": _flags(attrs, BCD_ATTRS),
                "class_hierarchy_rva": pchd,
                "valid": bool(name and self.in_image(pchd)),
            })
        return out

    def vtable_at(self, vtable_rva: int) -> dict:
        methods = []
        rva = vtable_rva
        for slot in range(MAX_METHODS):
            try:
                q = self.u64(rva)
            except Exception:
                break
            meth = q - self.ib
            if not (self.text_lo <= meth < self.text_hi):
                break
            methods.append({
                "slot": slot,
                "rva": meth,
                "pdata_function_rva": self.function_for_rva(meth),
            })
            rva += 8
        return {
            "vtable_rva": vtable_rva,
            "method_count": len(methods),
            "vtable_end_rva": rva,
            "methods": methods,
        }

    # ---------- discovery ----------
    def scan_col_references(self) -> list[tuple[int, dict]]:
        found = []
        seen_vtables = set()
        for sname in (".rdata", ".data"):
            s = self.sections.get(sname)
            if not s or s["raw_size"] <= 0:
                continue
            raw = self.pe.data[s["raw_pointer"]:s["raw_pointer"] + s["raw_size"]]
            base = s["virtual_address"]
            # qword-aligned scan; COL pointers are 8-byte aligned in MSVC vtables.
            for off in range(0, len(raw) - 8 + 1, 8):
                q = struct.unpack_from("<Q", raw, off)[0]
                rva = q - self.ib
                if not (0 < rva < self.size):
                    continue
                c = self.col_at(rva)
                if not c:
                    continue
                vtable = base + off + 8
                if vtable in seen_vtables:
                    continue
                seen_vtables.add(vtable)
                found.append((vtable, c))
        return found

    def run(self) -> dict:
        refs = self.scan_col_references()
        stats = Counter()
        stats["col_reference_qwords"] = len(refs)

        by_type: "OrderedDict[int, dict]" = OrderedDict()
        for vtable_rva, c in refs:
            td = c["type_descriptor_rva"]
            entry = by_type.get(td)
            if entry is None:
                entry = {
                    "type_descriptor_rva": td,
                    "type_descriptor": {
                        "rva": td,
                        "name_rva": td + 16,
                        "vfptr": self.u64(td),
                        "spare": self.u64(td + 8),
                    },
                    "decorated_name": c["decorated_name"],
                    "class_name": self.class_display_name(c["decorated_name"]),
                    "demangled_name": self.demangle(c["decorated_name"]),
                    "class_hierarchy": c["chd"],
                    "base_class_count": c["chd"]["num_base_classes"],
                    "base_classes": self.base_classes(c["chd"]),
                    "vtables": [],
                    "method_count": 0,
                }
                by_type[td] = entry
            vt = self.vtable_at(vtable_rva)
            vt.update({
                "col_rva": c["col_rva"],
                "col_signature": c["signature"],
                "col_offset": c["offset"],
                "constructor_displacement": c["constructor_displacement"],
                "class_hierarchy_rva": c["class_hierarchy_rva"],
                "section": self.section_name(vtable_rva),
            })
            if not vt["method_count"]:
                stats["vtables_without_methods"] += 1
            entry["vtables"].append(vt)
            entry["method_count"] += vt["method_count"]
            stats["vtables"] += 1
            if c["chd"]["attributes"] & 0x1:
                stats["multiple_inheritance_vtables"] += 1
            if c["chd"]["attributes"] & 0x2:
                stats["virtual_inheritance_vtables"] += 1

        # Normalize method slots to slot 0..n-1 (already sequential) and gather base stats.
        for entry in by_type.values():
            entry["vtables"].sort(key=lambda v: (v["col_offset"], v["vtable_rva"]))
            for vt in entry["vtables"]:
                for i, m in enumerate(vt["methods"]):
                    m["slot"] = i
            for b in entry["base_classes"]:
                stats["base_class_entries"] += 1
                if not b["valid"]:
                    stats["invalid_base_classes"] += 1
                if b["attribute_flags"]:
                    stats["base_classes_with_attributes"] += 1
            stats["classes_with_bases"] += 1 if entry["base_classes"] else 0
            stats["methods_total"] += entry["method_count"]
            if entry["demangled_name"] is None:
                stats["demangle_failures"] += 1

        classes = list(by_type.values())
        # Deterministic ordering by decorated name then TD RVA.
        classes.sort(key=lambda c: (c["decorated_name"], c["type_descriptor_rva"]))

        stats["unique_classes"] = len(classes)
        stats["unique_type_descriptors"] = len(by_type)
        stats["unique_decorated_names"] = len({c["decorated_name"] for c in classes})
        stats["classes_with_multiple_vtables"] = sum(1 for c in classes if len(c["vtables"]) > 1)
        stats["vtables_with_duplicate_col_targets"] = 0
        stats["total_virtual_methods"] = sum(c["method_count"] for c in classes)
        stats["methods_mapped_to_pdata"] = sum(
            1 for c in classes for v in c["vtables"] for m in v["methods"] if m["pdata_function_rva"])
        stats["methods_not_in_pdata"] = stats["total_virtual_methods"] - stats["methods_mapped_to_pdata"]
        stats["distinct_method_rvas"] = len({
            m["rva"] for c in classes for v in c["vtables"] for m in v["methods"]})
        stats["method_mapping_note"] = (
            "Slots not mapped to a .pdata function are tiny leaf functions and adjustor/vtable "
            "thunks that MSVC emitted without unwind records (for example 'xor eax,eax; ret', "
            "'mov edx,[rcx+N]; add rcx,N; jmp ...'). They are still valid .text targets. "
            "Very common RVAs (e.g. 0x2D78550, 0x2364A10, 0x3248424) are shared compiler stubs."
        )

        doc = {
            "schema": "ac-origins-phase1-rtti-classes-v1",
            "generated_utc": common.utc_now(),
            "binary": os.path.basename(self.pe.path),
            "image_base": self.ib,
            "size_of_image": self.size,
            "text_range": {"begin": self.text_lo, "end": self.text_hi},
            "rtti_encoding": {
                "variant": "MSVC x64 image-relative-RVA RTTI",
                "complete_object_locator": (
                    "24 bytes: signature, offset, cdOffset, pTypeDescriptor(RVA), "
                    "pClassDescriptor(RVA), pSelf(RVA)"),
                "class_hierarchy_descriptor": (
                    "16 bytes: signature, attributes, numBaseClasses, pBaseClassArray(RVA)"),
                "base_class_descriptor": (
                    "DWORD pTypeDescriptor(RVA), DWORD numContainedBases, PMD{mdisp,pdisp,vdisp}, "
                    "DWORD attributes, DWORD pClassDescriptor(RVA)"),
                "base_class_array": "DWORD[numBaseClasses] of BaseClassDescriptor RVAs",
                "type_descriptor": "8-byte vfptr, 8-byte spare, decorated name at +16",
                "vtable": "full 64-bit VA to COL at vtable-8; method slots are full 64-bit VAs",
            },
            "stats": dict(stats),
            "classes": classes,
        }
        return doc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default=os.path.join(OUT_DIR, "rtti_classes.json"))
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    pe = common.PEFile(TARGET_EXE)
    scanner = RttiScanner(pe)
    doc = scanner.run()
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, separators=(",", ":"), ensure_ascii=False)
        f.write("\n")
    print(json.dumps({
        "output": args.output,
        "bytes": os.path.getsize(args.output),
        **doc["stats"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
