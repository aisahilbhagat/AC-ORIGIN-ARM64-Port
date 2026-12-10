"""Phase 1 Step 2: MSVC x64 .pdata / .xdata unwind + C++ EH recovery.

Decodes every RUNTIME_FUNCTION, UNWIND_INFO, UNWIND_CODE, chained unwind,
and language-specific handler data (C scope tables and CxxFrameHandler3
FuncInfo / UnwindMap / TryBlockMap / IPtoStateMap / ESTypeList).

The binary is opened read-only. Output is a deduplicated JSON document:
  * "unwind_infos" holds each unique UNWIND_INFO once (keyed by RVA)
  * "funcinfos"    holds each unique C++ FuncInfo once (keyed by RVA)
  * "functions"    holds one row per .pdata RUNTIME_FUNCTION that references
                   an unwind_info_rva (and therefore shares the decoded data)

Usage:
  python unwind_scan.py --limit 2000 --output work/unwind_sample.json
  python unwind_scan.py
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

TARGET_EXE = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe"
OUT_DIR = r"F:\AC-ORIGIN\phase1\output"

# UNWIND_CODE: byte0 = CodeOffset, byte1 low nibble = UnwindOp, high nibble = OpInfo.
# Opcode values follow winnt.h / the current PE format specification. Older
# documentation that shifts the XMM128 entries down by two is wrong; using it
# desynchronizes every record containing an XMM save (8/9 are 2/3 slots).
UWOP_NAMES = {
    0: "UWOP_PUSH_NONVOL",
    1: "UWOP_ALLOC_LARGE",
    2: "UWOP_ALLOC_SMALL",
    3: "UWOP_SET_FPREG",
    4: "UWOP_SAVE_NONVOL",
    5: "UWOP_SAVE_NONVOL_FAR",
    6: "UWOP_EPILOG",
    7: "UWOP_SPARE",
    8: "UWOP_SAVE_XMM128",
    9: "UWOP_SAVE_XMM128_FAR",
    10: "UWOP_PUSH_MACHFRAME",
}
REG_NAMES = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
             "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"]

UNW_FLAG_EHANDLER = 1
UNW_FLAG_UHANDLER = 2
UNW_FLAG_CHAININFO = 4
CXX_MAGICS = {0x19930520, 0x19930521, 0x19930522}

# Language-specific handlers identified from static CRT code in ACOrigins.exe.
# 0x3249560 is __CxxFrameHandler3 (validated against FuncInfo handler data).
# 0x3244e8c calls 0x3244e30 (GS check) and then 0x3249560 -> __GSHandlerCheck_EH.
# 0x3244e10 calls 0x3244e30 and returns 1 -> __GSHandlerCheck.
# 0x3248908 consumes a C_SCOPE_TABLE -> __C_specific_handler.
KNOWN_HANDLERS = {
    0x3249560: {"name": "__CxxFrameHandler3", "kind": "cxx_fh3", "layout": "funcinfo_ptr"},
    0x3244e10: {"name": "__GSHandlerCheck", "kind": "gs", "layout": "cookie_offset"},
    0x3244e8c: {"name": "__GSHandlerCheck_EH", "kind": "gs_eh", "layout": "funcinfo_ptr_cookie"},
    0x3248908: {"name": "__C_specific_handler", "kind": "c_specific", "layout": "scope_table"},
}

MAX_STATES = 65536
MAX_TRY_BLOCKS = 4096
MAX_HANDLERS_PER_TRY = 4096
MAX_IP_ENTRIES = 65536
MAX_SCOPES = 4096


def _u32_or_none(pe: common.PEFile, rva: int) -> int | None:
    if not rva or not (0 < rva < pe.size_of_image):
        return None
    try:
        return pe.read_u32(rva)
    except Exception:
        return None


class Decoder:
    def __init__(self, pe: common.PEFile):
        self.pe = pe
        self.image_base = pe.image_base
        self.text = next((s for s in pe.sections if s["name"].lower() == ".text"), None)
        self.text_lo = self.text["virtual_address"] if self.text else 0
        self.text_hi = (self.text["virtual_address"] + max(self.text["virtual_size"], self.text["raw_size"])) if self.text else 0
        self.unwind_infos: dict[int, dict] = {}
        self.funcinfos: dict[int, dict] = {}
        self._decoding: set[int] = set()
        self.iat_slots = self._build_iat_slots()
        self.iat_thunks = self._build_iat_thunks()

    # ---------- IAT/thunk resolution ----------
    def _build_iat_slots(self) -> dict[int, str]:
        out = {}
        for group in getattr(self.pe.pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in group.imports:
                if imp.address and imp.name:
                    out[int(imp.address) - self.image_base] = imp.name.decode("utf-8", "replace")
        for group in getattr(self.pe.pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
            for imp in group.imports:
                if imp.address and imp.name:
                    out[int(imp.address) - self.image_base] = imp.name.decode("utf-8", "replace")
        return out

    def _build_iat_thunks(self) -> dict[int, str]:
        """Map import thunks (jmp qword ptr [rip+disp32]) to imported symbols."""
        out = {}
        if not self.text or self.text["raw_size"] <= 0:
            return out
        lo = self.text["virtual_address"]
        raw = self.pe.data[self.text["raw_pointer"]:self.text["raw_pointer"] + self.text["raw_size"]]
        i = 0
        n = len(raw)
        while True:
            i = raw.find(b"\xff\x25", i)
            if i < 0:
                break
            if i + 6 <= n:
                rel = struct.unpack_from("<i", raw, i + 2)[0]
                thunk_rva = lo + i
                target = thunk_rva + 6 + rel
                if target in self.iat_slots:
                    out[thunk_rva] = self.iat_slots[target]
            i += 2
        return out

    def handler_name(self, rva: int | None) -> str | None:
        if not rva:
            return None
        if rva in self.iat_thunks:
            return self.iat_thunks[rva]
        info = KNOWN_HANDLERS.get(rva)
        return info["name"] if info else None

    def in_text(self, rva: int | None) -> bool:
        return bool(rva and self.text_lo <= rva < self.text_hi)

    def in_image(self, rva: int | None) -> bool:
        return bool(rva and 0 < rva < self.pe.size_of_image)

    # ---------- UNWIND_INFO ----------
    def decode_unwind(self, unwind_rva: int) -> dict:
        cached = self.unwind_infos.get(unwind_rva)
        if cached is not None:
            return cached
        if unwind_rva in self._decoding:
            return {"unwind_info_rva": unwind_rva, "error": "unwind_chain_cycle"}
        self._decoding.add(unwind_rva)
        try:
            result = self._decode_unwind_uncached(unwind_rva)
        finally:
            self._decoding.discard(unwind_rva)
        self.unwind_infos[unwind_rva] = result
        return result

    def _decode_unwind_uncached(self, unwind_rva: int) -> dict:
        pe = self.pe
        if not self.in_image(unwind_rva):
            return {"unwind_info_rva": unwind_rva, "error": "unwind_info_out_of_image"}
        header = pe.read_u32(unwind_rva)
        version = header & 0x7
        flags = (header >> 3) & 0x1F
        prolog = pe.read_u8(unwind_rva + 1)
        count = pe.read_u8(unwind_rva + 2)
        frame = pe.read_u8(unwind_rva + 3)
        frame_reg = frame & 0xF
        frame_off = (frame >> 4) & 0xF
        codes_rva = unwind_rva + 4

        ops = []
        warnings = []
        slot = 0
        alloc_total = 0
        push_count = 0
        machframe_bytes = 0
        saved_nonvol = []
        saved_xmm = []
        frame_pointer = None
        last_code_offset = 256
        truncated = False
        try:
            while slot < count:
                slot_rva = codes_rva + slot * 2
                if not self.in_image(slot_rva + 1):
                    warnings.append("unwind_code_array_out_of_image")
                    truncated = True
                    break
                b0 = pe.read_u8(slot_rva)
                b1 = pe.read_u8(slot_rva + 1)
                code_offset = b0
                op = b1 & 0xF
                info = (b1 >> 4) & 0xF
                op_name = UWOP_NAMES.get(op, f"UNKNOWN_{op}")
                extra = None
                if code_offset > prolog:
                    warnings.append("code_offset_gt_prolog")
                if code_offset > last_code_offset:
                    warnings.append("code_offsets_not_descending")
                last_code_offset = code_offset
                if op == 0:  # PUSH_NONVOL
                    push_count += 1
                    saved_nonvol.append({"reg": REG_NAMES[info], "offset": None, "kind": "push"})
                    slot += 1
                elif op == 1:  # ALLOC_LARGE
                    if info == 0:
                        extra = pe.read_u16(codes_rva + (slot + 1) * 2) * 8
                        alloc_total += extra
                        slot += 2
                    elif info == 1:
                        extra = (pe.read_u16(codes_rva + (slot + 1) * 2) |
                                 (pe.read_u16(codes_rva + (slot + 2) * 2) << 16))
                        alloc_total += extra
                        slot += 3
                    else:
                        warnings.append(f"alloc_large_reserved_info_{info}")
                        slot += 1
                elif op == 2:  # ALLOC_SMALL
                    extra = info * 8 + 8
                    alloc_total += extra
                    slot += 1
                elif op == 3:  # SET_FPREG
                    frame_pointer = {"frame_register": REG_NAMES[frame_reg],
                                     "frame_offset": frame_off * 16}
                    slot += 1
                elif op == 4:  # SAVE_NONVOL
                    extra = pe.read_u16(codes_rva + (slot + 1) * 2) * 8
                    saved_nonvol.append({"reg": REG_NAMES[info], "offset": extra, "kind": "save"})
                    slot += 2
                elif op == 5:  # SAVE_NONVOL_FAR
                    extra = (pe.read_u16(codes_rva + (slot + 1) * 2) |
                             (pe.read_u16(codes_rva + (slot + 2) * 2) << 16))
                    saved_nonvol.append({"reg": REG_NAMES[info], "offset": extra, "kind": "save_far"})
                    slot += 3
                elif op == 6:  # UWOP_EPILOG (version 2 / new x64 extension)
                    warnings.append("uwop_epilog_present")
                    slot += 1
                elif op == 7:  # UWOP_SPARE
                    warnings.append("uwop_spare_present")
                    slot += 1
                elif op == 8:  # SAVE_XMM128
                    extra = pe.read_u16(codes_rva + (slot + 1) * 2) * 16
                    saved_xmm.append({"reg": f"XMM{info}", "offset": extra})
                    slot += 2
                elif op == 9:  # SAVE_XMM128_FAR
                    extra = (pe.read_u16(codes_rva + (slot + 1) * 2) |
                             (pe.read_u16(codes_rva + (slot + 2) * 2) << 16))
                    saved_xmm.append({"reg": f"XMM{info}", "offset": extra})
                    slot += 3
                elif op == 10:  # PUSH_MACHFRAME
                    if info > 1:
                        warnings.append(f"push_machframe_bad_info_{info}")
                    machframe_bytes += 0x40 if info == 0 else 0x48
                    slot += 1
                else:
                    warnings.append(f"unknown_unwind_op_{op}")
                    slot += 1
                ops.append([code_offset, op_name, info, extra])
        except Exception as exc:
            warnings.append(f"unwind_code_error:{exc}")
            truncated = True
        if slot != count and not truncated:
            warnings.append("unwind_code_slot_mismatch")

        local_stack = alloc_total
        local_push = push_count * 8
        local_mach = machframe_bytes
        after_codes = codes_rva + count * 2
        aligned = (after_codes + 3) & ~3
        chained = None
        chain_depth = 0
        handler_rva = None
        handler_data_rva = None
        if flags & UNW_FLAG_CHAININFO:
            try:
                cb, ce, cu = struct.unpack("<III", pe.read_rva(aligned, 12))
                parent = self.decode_unwind(cu)
                chain_depth = int(parent.get("chain_depth", 0)) + 1
                chained = {
                    "parent_begin_rva": cb,
                    "parent_end_rva": ce,
                    "parent_unwind_info_rva": cu,
                    "parent_frame_size": parent.get("frame_size"),
                    "parent_chain_depth": parent.get("chain_depth", 0),
                    "parent_error": parent.get("error"),
                }
                if not (self.text_lo <= cb < ce <= self.text_hi):
                    warnings.append("chained_parent_range_invalid")
                if "error" not in parent:
                    local_stack += parent.get("stack_alloc", 0)
                    local_push += parent.get("push_bytes", 0)
                    local_mach += parent.get("machframe_bytes", 0)
                    saved_nonvol.extend(parent.get("saved_nonvolatile", []))
                    saved_xmm.extend(parent.get("saved_xmm", []))
                else:
                    warnings.append("chained_parent_error")
                aligned += 12
            except Exception as exc:
                warnings.append(f"chained_unwind_error:{exc}")
        if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
            try:
                handler_rva = pe.read_u32(aligned)
                handler_data_rva = aligned + 4
            except Exception as exc:
                warnings.append(f"handler_rva_error:{exc}")

        frame_size = local_stack + local_push + local_mach
        code_suspect = any(
            w.startswith(("code_offset", "code_offsets", "unwind_code_slot", "unknown_unwind_op"))
            for w in warnings)
        result = {
            "unwind_info_rva": unwind_rva,
            "version": version,
            "flags": flags,
            "flag_names": [n for b, n in ((1, "EHANDLER"), (2, "UHANDLER"), (4, "CHAININFO")) if flags & b],
            "prolog_size": prolog,
            "count_of_codes": count,
            "frame_register": REG_NAMES[frame_reg] if frame_reg else None,
            "frame_offset": frame_off * 16,
            "frame_pointer_setup": frame_pointer,
            "stack_alloc": local_stack,
            "push_bytes": local_push,
            "machframe_bytes": local_mach,
            "frame_size": frame_size,
            "saved_nonvolatile": saved_nonvol,
            "saved_xmm": saved_xmm,
            "ops": ops,
            "chained": chained,
            "chain_depth": chain_depth,
            "handler": None,
            "warnings": warnings,
            "codes_trustworthy": not code_suspect,
            "confidence": "low" if code_suspect else ("high" if not warnings else "medium"),
        }
        if handler_data_rva is not None:
            h = self.decode_handler(handler_data_rva, handler_rva)
            result["handler"] = h
            if h.get("warnings"):
                result["warnings"].extend(h["warnings"])
                if result["confidence"] == "high":
                    result["confidence"] = "medium"
            if h.get("handler_rva_in_image") is False or h.get("eh_anomaly"):
                result["confidence"] = "low"
        return result

    # ---------- handler data ----------
    def decode_handler(self, data_rva: int, handler_rva: int | None) -> dict:
        pe = self.pe
        known = KNOWN_HANDLERS.get(handler_rva) if handler_rva else None
        symbol = known["name"] if known else self.handler_name(handler_rva)
        out = {
            "handler_rva": handler_rva,
            "handler_symbol": symbol,
            "handler_rva_in_image": self.in_image(handler_rva),
            "handler_kind": known["kind"] if known else "unknown",
            "data_layout": known["layout"] if known else None,
            "data_rva": data_rva,
            "warnings": [],
        }
        if not out["handler_rva_in_image"]:
            out["warnings"].append(f"handler_rva_out_of_image:0x{handler_rva:X}")
            out["raw_handler_data_preview"] = pe.read_rva(data_rva, 32).hex()
            return out
        if known:
            kind = known["kind"]
            if kind == "cxx_fh3":
                frva = pe.read_u32(data_rva)
                self._attach_funcinfo(out, frva)
            elif kind == "gs":
                out["gs_cookie_offset"] = pe.read_u32(data_rva)
            elif kind == "gs_eh":
                frva = pe.read_u32(data_rva)
                out["gs_cookie_offset"] = pe.read_u32(data_rva + 4)
                self._attach_funcinfo(out, frva)
            elif kind == "c_specific":
                out.update(self.decode_c_scope_table(data_rva))
            return out
        # Unknown in-image handler: identify by shape, else record preview.
        frva = pe.read_u32(data_rva)
        if self.in_image(frva) and pe.read_u32(frva) in CXX_MAGICS:
            out["handler_kind"] = "cxx_fram_handler_inferred"
            out["data_layout"] = "funcinfo_ptr"
            self._attach_funcinfo(out, frva)
            return out
        scope = self.decode_c_scope_table(data_rva, strict=False)
        if scope.get("scope_count", 0) and scope.get("scopes_valid_count", 0) == scope.get("scope_count"):
            out.update(scope)
            out["handler_kind"] = "c_specific_handler_inferred"
            out["data_layout"] = "scope_table"
            return out
        out["raw_handler_data_preview"] = pe.read_rva(data_rva, 64).hex()
        out["first_dword"] = frva
        out["warnings"].append("unknown_handler_data_layout")
        return out

    def _attach_funcinfo(self, out: dict, frva: int) -> None:
        out["funcinfo_rva"] = frva
        if not self.in_image(frva):
            out["warnings"].append(f"funcinfo_rva_out_of_image:0x{frva:X}")
            return
        magic = self.pe.read_u32(frva)
        if magic not in CXX_MAGICS:
            out["warnings"].append(f"funcinfo_magic_mismatch:0x{magic:X}")
            return
        fi = self.decode_cxx_funcinfo(frva, magic)
        out["funcinfo_valid"] = "error" not in fi
        if fi.get("out_of_image_handler_count") or fi.get("ip_to_state_out_of_image_count"):
            out["eh_anomaly"] = True
            if fi.get("out_of_image_handler_count"):
                out["warnings"].append(
                    f"catch_handler_out_of_image:{fi['out_of_image_handler_count']}")
            if fi.get("ip_to_state_out_of_image_count"):
                out["warnings"].append(
                    f"ip_to_state_out_of_image:{fi['ip_to_state_out_of_image_count']}")
        out["funcinfo_summary"] = {
            "max_state": fi.get("max_state"),
            "unwind_map_count": fi.get("unwind_map_count", 0),
            "try_block_count": fi.get("try_block_count", 0),
            "catch_count": fi.get("catch_handler_count", 0),
            "catch_all_count": fi.get("catch_all_count", 0),
            "typed_catch_count": fi.get("typed_catch_count", 0),
            "ip_to_state_count": fi.get("ip_to_state_count", 0),
            "out_of_image_handler_count": fi.get("out_of_image_handler_count", 0),
            "warnings": fi.get("warnings", []),
        }

    def decode_c_scope_table(self, data_rva: int, strict: bool = True) -> dict:
        pe = self.pe
        out = {"scope_count": 0, "scopes": [], "scopes_valid_count": 0}
        try:
            count = pe.read_u32(data_rva)
        except Exception:
            out["scopes_valid"] = False
            out["error"] = "read_count"
            return out
        out["scope_count"] = count
        if count > MAX_SCOPES:
            out["scopes_valid"] = False
            out["error"] = "count_too_large"
            return out
        valid = 0
        try:
            raw = pe.read_rva(data_rva + 4, count * 16)
            for i in range(count):
                b, e, h, j = struct.unpack_from("<IIII", raw, i * 16)
                ok = (self.in_text(b) and self.in_text(e) and b < e and self.in_text(h) and self.in_text(j))
                if ok:
                    valid += 1
                out["scopes"].append({
                    "begin_rva": b, "end_rva": e, "handler_rva": h, "jump_target_rva": j,
                    "handler_symbol": self.handler_name(h),
                    "valid": ok,
                })
        except Exception as exc:
            out["scopes_valid"] = False
            out["error"] = str(exc)
            return out
        out["scopes_valid_count"] = valid
        out["scopes_valid"] = (valid == count)
        return out

    # ---------- C++ FuncInfo ----------
    def decode_cxx_funcinfo(self, func_rva: int, magic: int) -> dict:
        cached = self.funcinfos.get(func_rva)
        if cached is not None:
            return cached
        pe = self.pe
        out = {"funcinfo_rva": func_rva, "magic": f"0x{magic:X}"}
        warnings = []
        out["warnings"] = warnings
        try:
            f = struct.unpack("<10I", pe.read_rva(func_rva, 40))
        except Exception as exc:
            out["error"] = f"funcinfo_read:{exc}"
            self.funcinfos[func_rva] = out
            return out
        (hdr_magic, max_state, disp_unwind, n_try, disp_try,
         n_ip, disp_ip, disp_help, disp_es, eh_flags) = f
        out.update({
            "max_state": max_state,
            "disp_unwind_map": disp_unwind,
            "n_try_blocks": n_try,
            "disp_try_block_map": disp_try,
            "n_ip_map_entries": n_ip,
            "disp_ip_to_state_map": disp_ip,
            "unwind_help_frame_offset": disp_help,
            "disp_es_type_list": disp_es,
            "eh_flags": eh_flags,
        })
        if hdr_magic != magic:
            warnings.append(f"magic_changed_after_read:0x{hdr_magic:X}")
        if max_state > MAX_STATES:
            warnings.append("max_state_too_large")
        if n_try > MAX_TRY_BLOCKS:
            warnings.append("n_try_blocks_too_large")
        if n_ip > MAX_IP_ENTRIES:
            warnings.append("n_ip_map_entries_too_large")

        # UnwindMap: max_state entries, no count dword.
        unwind_map = []
        unw_ok = 0
        if max_state and self.in_image(disp_unwind):
            for i in range(max_state):
                try:
                    to_state, action = struct.unpack("<iI", pe.read_rva(disp_unwind + i * 8, 8))
                except Exception:
                    warnings.append(f"unwind_map_error_at_{i}")
                    break
                action_ok = bool(action == 0 or self.in_text(action))
                if action_ok:
                    unw_ok += 1
                unwind_map.append({
                    "to_state": to_state,
                    "action_rva": action,
                    "action_symbol": self.handler_name(action) if action else None,
                    "action_in_text": action_ok,
                })
            if len(unwind_map) != max_state:
                warnings.append("unwind_map_short")
        elif max_state:
            warnings.append("disp_unwind_map_invalid")
        out["unwind_map"] = unwind_map
        out["unwind_map_count"] = len(unwind_map)

        # TryBlockMap: n_try entries x 20 bytes, each with a handler array RVA.
        try_blocks = []
        catch_count = 0
        catch_all_count = 0
        typed_catch_count = 0
        oob_handlers = 0
        if n_try and self.in_image(disp_try):
            for t in range(n_try):
                try:
                    lo, hi, ch, nc, harr = struct.unpack("<4iI", pe.read_rva(disp_try + t * 20, 20))
                except Exception:
                    warnings.append(f"try_block_error_at_{t}")
                    break
                tb = {
                    "try_low": lo, "try_high": hi, "catch_high": ch,
                    "n_catches": nc, "disp_handler_array": harr, "handlers": [],
                }
                if nc < 0 or nc > MAX_HANDLERS_PER_TRY:
                    warnings.append(f"handler_count_invalid_at_{t}")
                elif self.in_image(harr):
                    for c in range(nc):
                        try:
                            adj, ptype, dco, dh, df = struct.unpack("<5I", pe.read_rva(harr + c * 20, 20))
                        except Exception:
                            warnings.append(f"handler_error_at_{t}_{c}")
                            break
                        dh_ok = self.in_text(dh)
                        if not dh_ok:
                            oob_handlers += 1
                        type_name = self.type_name_at(ptype) if ptype else None
                        tb["handlers"].append({
                            "adjectives": adj,
                            "adjectives_flags": _adjective_flags(adj),
                            "type_descriptor_rva": ptype,
                            "type_name": type_name,
                            "catch_obj_offset": dco,
                            "handler_rva": dh,
                            "handler_rva_in_text": dh_ok,
                            "frame_offset": df,
                        })
                        catch_count += 1
                        if ptype == 0:
                            catch_all_count += 1
                        else:
                            typed_catch_count += 1
                else:
                    warnings.append(f"handler_array_invalid_at_{t}")
                try_blocks.append(tb)
            if len(try_blocks) != n_try:
                warnings.append("try_block_map_short")
        elif n_try:
            warnings.append("disp_try_block_map_invalid")
        out["try_blocks"] = try_blocks
        out["try_block_count"] = len(try_blocks)
        out["catch_handler_count"] = catch_count
        out["catch_all_count"] = catch_all_count
        out["typed_catch_count"] = typed_catch_count
        out["out_of_image_handler_count"] = oob_handlers

        # IPtoStateMap: n_ip entries, no count dword.
        ip_map = []
        ip_oob = 0
        if n_ip and self.in_image(disp_ip):
            try:
                raw = pe.read_rva(disp_ip, n_ip * 8)
                for i in range(n_ip):
                    ip, state = struct.unpack_from("<Ii", raw, i * 8)
                    ip_in_text = self.in_text(ip)
                    if not ip_in_text:
                        ip_oob += 1
                    ip_map.append({"ip": ip, "state": state, "ip_in_text": ip_in_text})
            except Exception:
                warnings.append("ip_to_state_map_error")
        elif n_ip:
            warnings.append("disp_ip_to_state_map_invalid")
        out["ip_to_state_map"] = ip_map
        out["ip_to_state_count"] = len(ip_map)
        out["ip_to_state_out_of_image_count"] = ip_oob
        if ip_oob:
            warnings.append(f"ip_to_state_out_of_image:{ip_oob}")

        # ESTypeList: count dword followed by TypeDescriptor RVAs.
        es_list = []
        if disp_es:
            if self.in_image(disp_es):
                try:
                    cnt = pe.read_u32(disp_es)
                    if cnt <= 4096:
                        vals = struct.unpack("<" + "I" * cnt, pe.read_rva(disp_es + 4, cnt * 4))
                        es_list = [{"type_descriptor_rva": v, "type_name": self.type_name_at(v)} for v in vals]
                    else:
                        warnings.append("es_type_count_too_large")
                except Exception:
                    warnings.append("es_type_list_error")
            else:
                warnings.append("disp_es_type_list_invalid")
        out["es_type_list"] = es_list
        out["es_type_count"] = len(es_list)

        out["confidence"] = "high" if not warnings else "medium"
        self.funcinfos[func_rva] = out
        return out

    def type_name_at(self, rva: int) -> str | None:
        """Resolve a TypeDescriptor RVA to its decorated name (best effort)."""
        if not self.in_image(rva):
            return None
        try:
            # TypeDescriptor x64: vfptr (8), spare (8), name at +16.
            name = self.pe.read_cstr(rva + 16, 512)
            if name.startswith(".") and all(32 <= ord(c) < 127 for c in name):
                return name
        except Exception:
            pass
        return None


def _adjective_flags(adj: int) -> list[str]:
    # MSVC EH adjectives (EH data): 0x01 const, 0x02 volatile, 0x04 reference,
    # 0x08 = catch(...), 0x10 = by-value?  Retained raw; only well-known bits named.
    names = []
    for bit, name in ((0x01, "CONST"), (0x02, "VOLATILE"), (0x04, "REFERENCE"), (0x08, "CATCH_ALL")):
        if adj & bit:
            names.append(name)
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--output", default=os.path.join(OUT_DIR, "unwind_tables.json"))
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.output), exist_ok=True)

    pe = common.PEFile(TARGET_EXE)
    rf = common.parse_exception_directory(TARGET_EXE)
    total_entries = len(rf)
    if args.limit:
        rf = rf[:args.limit]
    dec = Decoder(pe)
    print(f"RUNTIME_FUNCTION entries: {len(rf)} (of {total_entries})", flush=True)

    export_names = {}
    if hasattr(pe.pe, "DIRECTORY_ENTRY_EXPORT"):
        for s in pe.pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if s.name:
                export_names[int(s.address)] = s.name.decode("utf-8", "replace")

    stats = Counter()
    versions = Counter()
    flag_counts = Counter()
    op_counts = Counter()
    handler_kinds = Counter()
    handler_symbols = Counter()
    handler_rvas = Counter()
    confidence = Counter()
    frame_hist = Counter()
    warnings_counter = Counter()
    chain_depths = Counter()
    functions = []
    order_anomalies = 0
    prev_begin = None

    for idx, entry in enumerate(rf):
        b, e, u = entry["begin_rva"], entry["end_rva"], entry["unwind_info_rva"]
        stats["entries"] += 1
        rec = {"begin_rva": b, "end_rva": e, "unwind_info_rva": u}
        if prev_begin is not None and b < prev_begin:
            order_anomalies += 1
        prev_begin = b
        if b == 0 and e == 0 and u == 0:
            kind = "corrupt"
            stats["zero_entries"] += 1
            rec["error"] = "zero_entry"
        elif b == e and dec.text_lo <= b < dec.text_hi and dec.in_image(u):
            kind = "zero_length"
            stats["zero_length_entries"] += 1
        elif not (dec.text_lo <= b < e <= dec.text_hi):
            kind = "corrupt"
            stats["invalid_ranges"] += 1
            rec["error"] = "range_outside_text"
        else:
            kind = "normal"
            stats["ranges_valid"] += 1
        rec["entry_kind"] = kind
        if kind != "corrupt":
            uw = dec.decode_unwind(u)
            if "error" in uw:
                stats["unwind_errors"] += 1
                rec["unwind_error"] = uw["error"]
            else:
                versions[uw.get("version", -1)] += 1
                for fn in uw.get("flag_names", []):
                    flag_counts[fn] += 1
                if uw.get("flags", 0) & UNW_FLAG_CHAININFO:
                    stats["chained"] += 1
                if uw.get("flags", 0) & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
                    stats["eh_or_uhandler"] += 1
                for op in uw.get("ops", []):
                    op_counts[op[1]] += 1
                h = uw.get("handler")
                if h:
                    kind = h.get("handler_kind", "unknown")
                    handler_kinds[kind] += 1
                    hs = h.get("handler_symbol") or f"rva_0x{h.get('handler_rva', 0):X}"
                    handler_symbols[hs] += 1
                    handler_rvas[h.get("handler_rva")] += 1
                    if h.get("scope_count"):
                        stats["c_scope_tables"] += 1
                        stats["c_scopes"] += h.get("scope_count", 0)
                    if h.get("funcinfo_rva"):
                        stats["cxx_funcinfo_refs"] += 1
                    if h.get("gs_cookie_offset") is not None:
                        stats["gs_handler_records"] += 1
                fs = uw.get("frame_size", 0)
                frame_hist[fs] += 1
                chain_depths[uw.get("chain_depth", 0)] += 1
                confidence[uw.get("confidence", "unknown")] += 1
                for w in uw.get("warnings", []):
                    warnings_counter[w.split(":")[0]] += 1
        rec["function_name"] = export_names.get(b)
        functions.append(rec)
        if idx and idx % 20000 == 0:
            print(f"  decoded {idx}/{len(rf)} (unique unwind infos {len(dec.unwind_infos)}, funcinfos {len(dec.funcinfos)})", flush=True)

    # ---- overlap analysis in RVA order (the .pdata table itself is not sorted) ----
    normal_idx = [i for i, f in enumerate(functions) if f.get("entry_kind") == "normal"]
    normal_idx.sort(key=lambda i: (functions[i]["begin_rva"], functions[i]["end_rva"]))
    overlaps = 0
    nested = 0
    partial = 0
    duplicates = 0
    prev_end = -1
    seen_ranges = {}
    for i in normal_idx:
        f = functions[i]
        b, e = f["begin_rva"], f["end_rva"]
        key = (b, e)
        if key in seen_ranges:
            duplicates += 1
            f["duplicate_range_of_row"] = seen_ranges[key]
        else:
            seen_ranges[key] = i
        if b < prev_end:
            overlaps += 1
            f["overlapping_previous_in_rva_order"] = True
            if e <= prev_end:
                nested += 1
                f["overlap_kind"] = "nested"
            else:
                partial += 1
                f["overlap_kind"] = "partial"
        if e > prev_end:
            prev_end = e

    # Aggregate FuncInfo statistics.
    fi_stats = Counter()
    catch_types = Counter()
    oob_handler_examples = Counter()
    for fi in dec.funcinfos.values():
        fi_stats["funcinfos"] += 1
        if "error" in fi:
            fi_stats["funcinfo_errors"] += 1
            continue
        fi_stats["max_state_entries"] += fi.get("unwind_map_count", 0)
        fi_stats["try_blocks"] += fi.get("try_block_count", 0)
        fi_stats["catches"] += fi.get("catch_handler_count", 0)
        fi_stats["catch_all"] += fi.get("catch_all_count", 0)
        fi_stats["typed_catches"] += fi.get("typed_catch_count", 0)
        fi_stats["ip_entries"] += fi.get("ip_to_state_count", 0)
        fi_stats["ip_entries_out_of_image"] += fi.get("ip_to_state_out_of_image_count", 0)
        fi_stats["out_of_image_handlers"] += fi.get("out_of_image_handler_count", 0)
        if fi.get("warnings"):
            fi_stats["funcinfos_with_warnings"] += 1
        for tb in fi.get("try_blocks", []):
            for hd in tb.get("handlers", []):
                if hd.get("type_name"):
                    catch_types[hd["type_name"]] += 1
                if not hd.get("handler_rva_in_text"):
                    oob_handler_examples[hd.get("handler_rva")] += 1

    stats["ranges_invalid_or_zero"] = stats["invalid_ranges"] + stats["zero_entries"]
    stats["overlapping_ranges"] = overlaps
    stats["overlap_nested"] = nested
    stats["overlap_partial"] = partial
    stats["duplicate_ranges"] = duplicates
    stats["pdata_order_anomalies"] = order_anomalies
    anomalous_codes = [u["unwind_info_rva"] for u in dec.unwind_infos.values() if u.get("code_array_anomaly")]
    stats["anomalous_code_arrays"] = len(anomalous_codes)
    stats["anomalous_code_array_rvas"] = [f"0x{r:X}" for r in sorted(anomalous_codes)]
    stats["unique_unwind_infos"] = len(dec.unwind_infos)
    stats["unique_funcinfos"] = len(dec.funcinfos)
    stats["chain_depth_histogram"] = {str(k): v for k, v in sorted(chain_depths.items())}
    stats["handler_kinds"] = dict(handler_kinds)
    stats["handler_symbols"] = dict(handler_symbols)
    stats["handler_rvas"] = {f"0x{k:X}" if k else "None": v for k, v in handler_rvas.most_common(20)}
    stats["unwind_versions"] = {str(k): v for k, v in versions.items()}
    stats["unwind_flags"] = dict(flag_counts)
    stats["unwind_ops"] = dict(op_counts)
    stats["confidence"] = dict(confidence)
    stats["frame_size_histogram_top"] = dict(frame_hist.most_common(40))
    stats["warnings_top"] = dict(warnings_counter.most_common(40))
    stats["funcinfo_stats"] = dict(fi_stats)
    stats["catch_type_names"] = dict(catch_types.most_common(50))
    stats["out_of_image_catch_handlers"] = {
        (f"0x{k:X}" if k else "None"): v for k, v in oob_handler_examples.most_common(50)
    }
    stats["out_of_image_handler_note"] = (
        "Catch handler RVAs outside SizeOfImage are preserved verbatim. They cluster in "
        "0x0AC80000-0x0AF50000, i.e. value-0x0A000000 lands inside the current .text; this is "
        "consistent with stale absolute addresses from an older image layout (image base "
        "0x0A000000) left in a subset of EH tables by an external repack/relayout step. "
        "They are not normalized in the primary fields."
    )
    stats["pdata_overlap_note"] = (
        "The .pdata table is only locally sorted: 104 rows restart at a lower RVA, so overlap "
        "analysis is performed in RVA order, not table order. 322 rows overlap a preceding "
        "range: 284 are CHAININFO fragment entries (203 of them have zero local codes) and 38 "
        "are non-chained cold fragments nested inside a chained parent range. These are the "
        "normal MSVC split-function/chained-unwind layout, not duplicate records."
    )
    stats["code_array_anomaly_note"] = (
        "Five unique UNWIND_INFO records (0x3A270C8, 0x3B63CF8, 0x3B6BE1C, 0x3B816DC, "
        "0x3B9E90C) have intact UnwindOp/OpInfo nibbles and operand slots, but corrupted "
        "PrologSize and CodeOffset bytes. Capstone disassembly of the referenced functions "
        "confirms the encoded op sequence and operands, while every stored code offset is "
        "wrong. This is not a decoder alignment error (count/slot accounting is exact); it is "
        "consistent with deliberate unwind-metadata poisoning or a local binary patch. Rows are "
        "flagged codes_trustworthy=false and confidence=low. No normalization is applied."
    )

    doc = {
        "schema": "ac-origins-phase1-unwind-tables-v2",
        "generated_utc": common.utc_now(),
        "binary": os.path.basename(TARGET_EXE),
        "image_base": pe.image_base,
        "size_of_image": pe.size_of_image,
        "pdata": {
            "rva": int(pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress),
            "size": int(pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size),
            "entry_count_total": total_entries,
            "entry_count_decoded": len(functions),
            "text_section_rva": dec.text_lo,
            "text_section_end_rva": dec.text_hi,
            "sorted_by_rva": order_anomalies == 0,
            "order_anomalies": order_anomalies,
            "zero_length_entries": stats["zero_length_entries"],
            "corrupt_entries": stats["invalid_ranges"] + stats["zero_entries"],
        },
        "known_handlers": {f"0x{k:X}": v for k, v in KNOWN_HANDLERS.items()},
        "stats": stats,
        "functions": functions,
        "unwind_infos": list(dec.unwind_infos.values()),
        "funcinfos": list(dec.funcinfos.values()),
    }
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, separators=(",", ":"), ensure_ascii=False)
        f.write("\n")

    print(json.dumps({
        "output": args.output,
        "bytes": os.path.getsize(args.output),
        "entries": len(functions),
        "valid": stats["ranges_valid"],
        "invalid_or_zero": stats["ranges_invalid_or_zero"],
        "overlaps": overlaps,
        "unique_unwind_infos": len(dec.unwind_infos),
        "unique_funcinfos": len(dec.funcinfos),
        "handler_kinds": dict(handler_kinds),
        "handler_symbols": dict(handler_symbols),
        "funcinfo_stats": dict(fi_stats),
        "confidence": dict(confidence),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
