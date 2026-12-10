"""Phase 1 Step 4: function CFG, ISA tagging, and dependency-ordered lifting batches.

For every valid .pdata function this pass performs a deterministic linear
disassembly and records:
  * direct call / tail-jump targets and indirect call sites
  * resolved IAT imports (direct and via import thunks)
  * MSVC jump-table switches (relative int32 and absolute qword tables)
  * RIP-relative string references
  * RIP-relative vtable references resolved through rtti_classes.json
  * SSE / AVX / AVX-512 / FMA / AES / BMI / x87 / atomic instruction tags

The global call graph is condensed into strongly connected components and
topologically ordered callee-first.  Functions are then partitioned into seven
lifting batches by an evidence-scored domain heuristic and written as
batch_01_math_simd.json ... batch_07_d3d11_render_frontend.json, each sorted by
(SCC rank, RVA).

Binary is opened read-only.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import struct
import sys
from collections import Counter, defaultdict
from bisect import bisect_right

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone import x86 as cs_x86
from capstone.x86 import (
    X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_PREFIX_LOCK,
)

# 64-bit / 32-bit register families, so `mov edx, ...` feeds `jmp rdx`.
REG_FAMILY = {}
for _r64, _r32 in (
    ("RAX", "EAX"), ("RBX", "EBX"), ("RCX", "ECX"), ("RDX", "EDX"),
    ("RSI", "ESI"), ("RDI", "EDI"), ("RBP", "EBP"), ("RSP", "ESP"),
    ("R8", "R8D"), ("R9", "R9D"), ("R10", "R10D"), ("R11", "R11D"),
    ("R12", "R12D"), ("R13", "R13D"), ("R14", "R14D"), ("R15", "R15D"),
):
    _fam = getattr(cs_x86, "X86_REG_" + _r64)
    REG_FAMILY[getattr(cs_x86, "X86_REG_" + _r64)] = _fam
    REG_FAMILY[getattr(cs_x86, "X86_REG_" + _r32)] = _fam

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

TARGET_EXE = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe"
OUT_DIR = r"F:\AC-ORIGIN\phase1\output"
BATCH_DIR = os.path.join(OUT_DIR, "batches")

MAX_METHOD_TABLE = 4096

BATCHES = [
    ("batch_01_math_simd", "Math, SIMD and low-level numeric kernels"),
    ("batch_02_crt_runtime", "CRT/runtime, memory, string, exception and crypto glue"),
    ("batch_03_engine_core", "Engine core: containers, serialization, scene graph, job system"),
    ("batch_04_physics_animation", "Havok physics, collision, animation and ragdoll"),
    ("batch_05_audio", "Audio, video and Bink playback"),
    ("batch_06_platform_online_io", "Win32 platform, filesystem, threads, online/Steam/Uplay/Tobii"),
    ("batch_07_d3d11_render_frontend", "D3D11/DXGI render frontend, shaders, Scaleform/UI"),
]

X87_MNEMONICS = {
    "fld", "fst", "fstp", "fild", "fist", "fistp", "fisttp", "fldz", "fld1", "fldpi",
    "fldl2e", "fldl2t", "fldlg2", "fldln2", "fxch", "fabs", "fchs", "fsqrt", "fscale",
    "frndint", "fprem", "fprem1", "fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp",
    "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp", "fcom", "fcomp", "fcompp",
    "fucom", "fucomp", "fucompp", "fucomi", "fucomip", "fcomi", "fcomip", "ftst",
    "fxam", "f2xm1", "fyl2x", "fyl2xp1", "fpatan", "fptan", "fsin", "fcos", "fsincos",
    "fstenv", "fldenv", "fsave", "frstor", "fnstcw", "fldcw", "fnstsw", "fwait", "finit",
    "fninit", "fclex", "fnclex", "ffree", "fdecstp", "fincstp", "fcmovb", "fcmove",
    "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
}

ATOMIC_MNEMONICS = {
    "xchg", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b",
    "mfence", "lfence", "sfence", "pause",
}

BMI_MNEMONICS = {
    "andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi", "mulx", "pdep", "pext",
    "rorx", "sarx", "shlx", "shrx", "tzcnt", "lzcnt",
}

RENDER_TOKENS = {
    "d3d11", "d3d12", "dxgi", "d3dcompiler", "gfsdk", "aftermath", "nvapi", "amdxx",
    "render", "renderer", "shader", "texture", "swapchain", "swap_chain", "viewport",
    "rasterizer", "framegraph", "framebuffer", "postprocess", "postfx", "bloom", "tone",
    "lighting", "shadow", "material", "scaleform", "gfx", "flash", "movie", "hud",
    "sprite", "mesh", "indexbuffer", "vertexbuffer", "pipeline", "dsv", "rtv", "srv",
}
AUDIO_TOKENS = {
    "audio", "sound", "wwise", "xaudio", "bink", "mix", "reverb", "voice", "music",
    "dsp", "vorbis", "opus", "speaker", "soundbank", "playback",
}
PLATFORM_TOKENS = {
    "steam", "steamapi", "uplay", "ubisoft", "tobii", "network", "socket", "http",
    "online", "matchmaking", "telemetry", "savegame", "registry", "filesystem",
    "thread", "critical_section", "mutex", "crash", "platform", "win32", "winapi",
    "overlay", "achievement", "dlc", "entitlement",
}
PHYSICS_TOKENS = {
    "hknp", "hkcd", "hkp", "hcl", "havok", "physics", "collision", "rigidbody",
    "ragdoll", "constraint", "broadphase", "solver", "contact", "shape", "convex",
    "capsule", "sphere", "aabb", "raycast", "simd", "hksimd", "hkvector", "hkmatrix",
    "hkquaternion", "hka", "animation", "skeleton", "bone", "pose", "retarget",
}
MATH_TOKENS = {
    "math", "vector", "matrix", "quaternion", "aabb", "transform", "scalar",
    "interpolate", "lerp", "slerp", "noise", "random", "hash", "fixed", "float",
    "simd", "sse", "avx", "trig", "sqrt",
}
CRT_TOKENS = {
    "memcpy", "memset", "memmove", "malloc", "calloc", "realloc", "free", "strlen",
    "strcmp", "strcpy", "printf", "sprintf", "exception", "throw", "type_info",
    "operator", "deleting_destructor", "scalar_deleting", "vector_deleting",
    "purecall", "security_check_cookie", "crt", "runtime", "allocator", "hash_map",
}

# Import-module overrides that outweigh generic token matches.
def module_batch(module: str) -> str | None:
    m = module.lower()
    if any(k in m for k in ("d3d11", "d3d12", "dxgi", "d3dcompiler", "gfsdk", "nvapi")):
        return "batch_07_d3d11_render_frontend"
    if any(k in m for k in ("xaudio", "wwise", "bink", "fmod")):
        return "batch_05_audio"
    if any(k in m for k in ("steam_api", "uplay", "tobii", "ws2_32", "iphlpapi", "wininet", "winhttp")):
        return "batch_06_platform_online_io"
    if any(k in m for k in ("msvcrt", "vcruntime", "ucrtbase")):
        return "batch_02_crt_runtime"
    return None


class CfgScanner:
    def __init__(self, pe: common.PEFile, functions: list[dict], imports: list[dict], rtti: dict):
        self.pe = pe
        self.ib = pe.image_base
        self.functions = functions
        self.text = next(s for s in pe.sections if s["name"].lower() == ".text")
        self.text_lo = self.text["virtual_address"]
        self.text_hi = self.text_lo + max(self.text["virtual_size"], self.text["raw_size"])
        self.text_bytes = pe.data[self.text["raw_pointer"]:self.text["raw_pointer"] + self.text["raw_size"]]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

        # IAT slot -> import record
        self.iat = {}
        for imp in imports:
            rva = imp.get("iat_rva")
            if rva:
                self.iat[rva] = imp
        # import thunks in .text: FF 25 <disp32>
        self.thunks = {}
        self._build_thunks()
        # vtable RVA -> display class name
        self.vtables = {}
        for cls in rtti.get("classes", []):
            for vt in cls.get("vtables", []):
                self.vtables[vt["vtable_rva"]] = cls["class_name"]
        # function begin lookup
        self.func_begins = sorted(f["begin_rva"] for f in functions)
        self.func_by_begin = {f["begin_rva"]: f for f in functions}
        # caches for repeated RIP-relative targets and switch tables
        self._string_cache: dict[int, str | None] = {}
        self._table_cache: dict[tuple[int, str], tuple[int, list[int]]] = {}
        self._reg_defs: dict[int, tuple[str, int | None]] = {}

    def _build_thunks(self) -> None:
        raw = self.text_bytes
        base = self.text_lo
        i = 0
        n = len(raw)
        while True:
            i = raw.find(b"\xff\x25", i)
            if i < 0 or i + 6 > n:
                break
            rel = struct.unpack_from("<i", raw, i + 2)[0]
            target = base + i + 6 + rel
            if target in self.iat:
                self.thunks[base + i] = target
            i += 2

    def _import_at(self, rva: int) -> dict | None:
        slot = self.iat.get(rva)
        if slot:
            return slot
        thunk_target = self.thunks.get(rva)
        if thunk_target is not None:
            return self.iat.get(thunk_target)
        return None

    def _read_string(self, rva: int) -> str | None:
        if rva in self._string_cache:
            return self._string_cache[rva]
        s = self.pe.section_for_rva(rva)
        if not s or s["name"].lower() not in (".rdata", ".data"):
            self._string_cache[rva] = None
            return None
        try:
            raw = self.pe.read_rva(rva, 96)
        except Exception:
            self._string_cache[rva] = None
            return None
        z = raw.find(b"\x00")
        if z < 6:
            self._string_cache[rva] = None
            return None
        raw = raw[:z]
        if len(raw) > 80:
            self._string_cache[rva] = None
            return None
        if sum(1 for b in raw if 32 <= b < 127) < len(raw) - 1:
            self._string_cache[rva] = None
            return None
        try:
            out = raw.decode("ascii")
        except Exception:
            self._string_cache[rva] = None
            return None
        self._string_cache[rva] = out
        return out

    def _scan_table(self, table_rva: int, kind: str) -> tuple[int, list[int]]:
        key = (table_rva, kind)
        cached = self._table_cache.get(key)
        if cached is not None:
            return cached
        entries = []
        if kind == "absolute_qword":
            for i in range(MAX_METHOD_TABLE):
                try:
                    q = self.pe.read_u64(table_rva + i * 8)
                except Exception:
                    break
                rva = q - self.ib
                if not (self.text_lo <= rva < self.text_hi):
                    break
                entries.append(rva)
        elif kind == "relative_i32":
            for i in range(MAX_METHOD_TABLE):
                try:
                    v = self.pe.read_i32(table_rva + i * 4)
                except Exception:
                    break
                rva = table_rva + v
                if not (self.text_lo <= rva < self.text_hi):
                    break
                entries.append(rva)
        elif kind == "relative_image_i32":
            # Image-base-relative switch: each dword is a target RVA directly.
            for i in range(MAX_METHOD_TABLE):
                try:
                    rva = self.pe.read_u32(table_rva + i * 4)
                except Exception:
                    break
                if not (self.text_lo <= rva < self.text_hi):
                    break
                entries.append(rva)
        result = (len(entries), entries[:32])
        self._table_cache[key] = result
        return result

    def scan_function(self, f: dict, skip_ranges: list[tuple[int, int]] | None = None) -> dict:
        begin, end = f["begin_rva"], f["end_rva"]
        code = self.text_bytes[begin - self.text_lo:end - self.text_lo]
        rec = {
            "begin_rva": begin,
            "end_rva": end,
            "unwind_info_rva": f["unwind_info_rva"],
            "size": end - begin,
            "insn_count": 0,
            "insn_bytes": 0,
            "skipped_table_bytes": 0,
            "simd_insn_count": 0,
            "avx_insn_count": 0,
            "avx512_insn_count": 0,
            "fma_insn_count": 0,
            "x87_insn_count": 0,
            "atomic_insn_count": 0,
            "calls": [],
            "imports": [],
            "switch_tables": [],
            "strings": [],
            "rtti_refs": [],
            "tags": [],
            "invalid_bytes": 0,
        }
        calls = {}
        imports = {}
        switches = []
        strings = []
        rtti_refs = []
        flags = set()
        recent = []
        self._reg_defs = {}
        skip = sorted(skip_ranges or ())
        offset = 0
        restarts = 0
        while offset < len(code):
            cur = begin + offset
            skipped = False
            for lo, hi in skip:
                if lo <= cur < hi:
                    rec["skipped_table_bytes"] += hi - cur
                    offset = hi - begin
                    skipped = True
                    break
            if skipped:
                continue
            # Never let an instruction cross into an embedded data table.
            limit = len(code)
            for lo, hi in skip:
                if offset < lo - begin:
                    limit = min(limit, lo - begin)
                    break
            consumed = 0
            for insn in self.md.disasm(code[offset:limit], self.ib + begin + offset):
                consumed += insn.size
                self._visit(insn, rec, flags, calls, imports, switches, strings, rtti_refs, recent)
            if consumed == 0:
                rec["invalid_bytes"] += 1
                offset += 1
                restarts += 1
                if restarts > 64:
                    break
            else:
                offset += consumed
        rec["calls"] = []
        for t, k in sorted(calls.items()):
            if k == "tail" and t != begin and t not in self.func_by_begin:
                in_code = False
                cur = begin
                for lo, hi in skip:
                    if cur < lo and cur <= t < lo:
                        in_code = True
                        break
                    cur = max(cur, hi)
                if not in_code and cur <= t < end:
                    in_code = True
                if in_code:
                    continue
            rec["calls"].append({"target_rva": t, "kind": k})
        rec["imports"] = [imports[k] for k in sorted(imports)]
        rec["switch_tables"] = switches
        rec["strings"] = strings[:8]
        rec["rtti_refs"] = rtti_refs[:8]
        if flags:
            rec["tags"] = sorted(flags)
        return rec

    def _visit(self, insn, rec, flags, calls, imports, switches, strings, rtti_refs, recent):
        rva = insn.address - self.ib
        rec["insn_count"] += 1
        rec["insn_bytes"] += insn.size
        mn = insn.mnemonic
        op_str = insn.op_str

        if "xmm" in op_str:
            rec["simd_insn_count"] += 1
            flags.add("SSE")
            if mn.startswith("v") or "ymm" in op_str:
                rec["avx_insn_count"] += 1
                flags.add("AVX")
        if "ymm" in op_str:
            rec["avx_insn_count"] += 1
            flags.add("AVX")
        if "zmm" in op_str:
            rec["avx512_insn_count"] += 1
            flags.add("AVX512")
        if "fmadd" in mn or "fmsub" in mn or "fnmadd" in mn or "fnmsub" in mn:
            rec["fma_insn_count"] += 1
            flags.add("FMA")
        if mn.startswith("aes"):
            flags.add("AES")
        if mn in BMI_MNEMONICS:
            flags.add("BMI")
        if mn in X87_MNEMONICS or "st(" in op_str:
            rec["x87_insn_count"] += 1
            flags.add("X87")
        if mn in ATOMIC_MNEMONICS or X86_PREFIX_LOCK in insn.prefix:
            rec["atomic_insn_count"] += 1
            flags.add("ATOMICS")

        # direct call / jump
        if mn in ("call", "jmp") and insn.operands:
            op = insn.operands[0]
            if op.type == X86_OP_IMM:
                target = insn.operands[0].imm - self.ib
                if mn == "call":
                    if self.text_lo <= target < self.text_hi:
                        calls[target] = "direct"
                        imp = self._import_at(target)
                        if imp:
                            imports[(imp["module"], imp["symbol"])] = {
                                "module": imp["module"], "symbol": imp["symbol"],
                                "bucket": imp.get("bucket"),
                            }
                else:
                    if self.text_lo <= target < self.text_hi and target != rec["begin_rva"]:
                        calls.setdefault(target, "tail")
            elif op.type == X86_OP_MEM:
                mem = op.mem
                if mem.base == X86_REG_RIP:
                    target = insn.address + insn.size + mem.disp - self.ib
                    imp = self._import_at(target)
                    if imp:
                        imports[(imp["module"], imp["symbol"])] = {
                            "module": imp["module"], "symbol": imp["symbol"],
                            "bucket": imp.get("bucket"),
                        }
                    elif mn == "jmp" and not self.iat.get(target):
                        n, entries = self._scan_table(target, "absolute_qword")
                        if n >= 3:
                            switches.append({
                                "insn_rva": rva, "table_rva": target,
                                "kind": "absolute_qword", "entry_count": n,
                                "entries_sample": entries,
                            })
                elif mem.index != 0 and mn == "jmp":
                    # jmp qword ptr [rip + index*8 + disp] is RIP-based above;
                    # other indexed forms are dynamic dispatch, not a static table.
                    pass
            elif op.type == X86_OP_REG and mn == "jmp":
                self._detect_reg_switch(insn, rva, recent, switches)

        # lea rip-relative: strings and vtables
        if mn == "lea" and insn.operands and insn.operands[0].type == X86_OP_REG:
            if len(insn.operands) > 1 and insn.operands[1].type == X86_OP_MEM \
                    and insn.operands[1].mem.base == X86_REG_RIP:
                target = insn.address + insn.size + insn.operands[1].mem.disp - self.ib
                if target in self.vtables:
                    rtti_refs.append(self.vtables[target])
                else:
                    s = self._read_string(target)
                    if s and s not in strings:
                        strings.append(s)

        # keep a small lookback window for switch detection
        if mn in ("mov", "movsxd", "lea", "add", "cmp", "test", "sub", "xor"):
            info = {"rva": rva, "mn": mn, "dst": None, "mem": None, "size": 0}
            if insn.operands and insn.operands[0].type == X86_OP_REG:
                info["dst"] = insn.operands[0].reg
            if len(insn.operands) > 1:
                src = insn.operands[1]
                info["size"] = src.size
                if src.type == X86_OP_REG:
                    info["src_reg"] = src.reg
                elif src.type == X86_OP_MEM:
                    m = src.mem
                    info["mem"] = {
                        "base": m.base, "index": m.index, "scale": m.scale, "disp": m.disp,
                    }
                    if m.base == X86_REG_RIP:
                        target_rva = insn.address + insn.size + m.disp - self.ib
                        info["rip_target"] = target_rva
                        if target_rva == 0:
                            # lea reg, [rip - next_rva] => reg = image base
                            info["image_base_reg"] = True
            recent.append(info)
            if len(recent) > 24:
                del recent[0]
        self._track_reg_def(insn, mn)

    _READ_ONLY_MNEMONICS = {
        "cmp", "test", "bt", "push", "call", "jmp", "ret", "nop", "int3", "ud2",
        "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw",
        "clflush", "clflushopt", "invlpg", "pause", "mfence", "lfence", "sfence",
        "endbr64", "endbr32",
    }

    def _track_reg_def(self, insn, mn) -> None:
        """Record what the last writer of each GPR family produced.

        Tracks image-base leas (`lea reg, [rip - next_rva]`) and table leas
        across the whole function, not just the recent-instruction window.
        """
        if mn in self._READ_ONLY_MNEMONICS or not insn.operands:
            return
        op0 = insn.operands[0]
        if op0.type != X86_OP_REG:
            return
        fam = REG_FAMILY.get(op0.reg, op0.reg)
        if mn == "lea" and len(insn.operands) > 1 and insn.operands[1].type == X86_OP_MEM:
            m = insn.operands[1].mem
            if m.base == X86_REG_RIP:
                target_rva = insn.address + insn.size + m.disp - self.ib
                self._reg_defs[fam] = ("ib", None) if target_rva == 0 else ("rip", target_rva)
                return
            if m.index == 0 and m.disp == 0 and m.base:
                src_fam = REG_FAMILY.get(m.base, m.base)
                if self._reg_defs.get(src_fam, ("", None))[0] == "ib":
                    self._reg_defs[fam] = ("ib", None)
                    return
        elif mn == "mov" and len(insn.operands) > 1 and insn.operands[1].type == X86_OP_REG:
            src_fam = REG_FAMILY.get(insn.operands[1].reg, insn.operands[1].reg)
            if self._reg_defs.get(src_fam, ("", None))[0] == "ib":
                self._reg_defs[fam] = ("ib", None)
                return
        self._reg_defs[fam] = ("other", None)

    def _detect_reg_switch(self, insn, rva, recent, switches):
        jreg = insn.operands[0].reg
        jfam = REG_FAMILY.get(jreg, jreg)
        li = None
        load = None
        # Match the newest indexed load feeding the jump register, allowing
        # 32-bit writes (mov edx / movsxd rax) that alias the 64-bit jump reg.
        for i in range(len(recent) - 1, -1, -1):
            info = recent[i]
            if not info["mem"] or not info["mem"]["index"]:
                continue
            if info["size"] not in (4, 8):
                continue
            if info["dst"] is None or REG_FAMILY.get(info["dst"], info["dst"]) != jfam:
                continue
            li, load = i, info
            break
        if load is None:
            return
        mem = load["mem"]
        base = mem["base"]
        if not base:
            return
        base_fam = REG_FAMILY.get(base, base)
        definition = self._reg_defs.get(base_fam)
        if definition is None:
            return
        def_kind, def_target = definition
        if def_kind == "ib":
            # mov r32, [image_base + idx*4 + table_rva] / add r64, image_base
            table_rva = mem["disp"] & 0xFFFFFFFF
            if load["size"] != 4:
                return
            kind = "relative_image_i32"
        elif def_kind == "rip" and def_target is not None:
            table_rva = def_target + mem["disp"]
            if load["size"] == 4:
                kind = "relative_i32"
            elif load["size"] == 8:
                kind = "absolute_qword"
            else:
                return
        else:
            return
        if not (0 < table_rva < self.pe.size_of_image):
            return
        n, entries = self._scan_table(table_rva, kind)
        if n >= 3:
            switches.append({
                "insn_rva": rva, "table_rva": table_rva, "kind": kind,
                "entry_count": n, "entries_sample": entries,
            })


# ---------------- batch classification ----------------

def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged = []
    for lo, hi in sorted(ranges):
        if hi <= lo:
            continue
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def classify(rec: dict) -> tuple[str, int, list[str]]:
    tokens = []
    evidence = []
    score = defaultdict(int)
    for imp in rec["imports"]:
        mod = (imp.get("module") or "").lower()
        sym = (imp.get("symbol") or "").lower()
        b = module_batch(mod)
        if b:
            score[b] += 12
            evidence.append(f"import:{imp.get('module')}!{imp.get('symbol')}")
        tokens.append(mod)
        tokens.append(sym)
    for name in rec["rtti_refs"]:
        tokens.append(name.lower())
    for s in rec["strings"]:
        tokens.append(s.lower())
    token_text = " ".join(tokens)
    for t in RENDER_TOKENS:
        if t in token_text:
            score["batch_07_d3d11_render_frontend"] += 3
            evidence.append(f"token:{t}")
    for t in AUDIO_TOKENS:
        if t in token_text:
            score["batch_05_audio"] += 3
            evidence.append(f"token:{t}")
    for t in PLATFORM_TOKENS:
        if t in token_text:
            score["batch_06_platform_online_io"] += 3
            evidence.append(f"token:{t}")
    for t in PHYSICS_TOKENS:
        if t in token_text:
            score["batch_04_physics_animation"] += 3
            evidence.append(f"token:{t}")
    for t in MATH_TOKENS:
        if t in token_text:
            score["batch_01_math_simd"] += 1
            evidence.append(f"token:{t}")
    for t in CRT_TOKENS:
        if t in token_text:
            score["batch_02_crt_runtime"] += 2
            evidence.append(f"token:{t}")

    size = max(1, rec["insn_bytes"])
    simd_density = rec["simd_insn_count"] / size
    if rec["simd_insn_count"] >= 8 and simd_density >= 0.05:
        score["batch_01_math_simd"] += 4
        evidence.append(f"simd:{rec['simd_insn_count']}/{rec['insn_count']}")
    if rec["avx_insn_count"] >= 4:
        score["batch_01_math_simd"] += 2
    if rec["x87_insn_count"] >= 4:
        score["batch_01_math_simd"] += 2
    if rec["atomic_insn_count"] and rec["imports"]:
        score["batch_06_platform_online_io"] += 1

    if not score:
        return "batch_03_engine_core", 0, evidence[:8]
    best = max(score.items(), key=lambda kv: (kv[1], kv[0]))
    if best[1] < 3 or best[0] == "batch_01_math_simd" and simd_density < 0.03:
        return "batch_03_engine_core", best[1], evidence[:8]
    return best[0], best[1], evidence[:8]


# ---------------- SCC / topological order ----------------

def tarjan_scc(nodes: list[int], adj: dict[int, list[int]]) -> tuple[dict[int, int], list[int]]:
    index_counter = [0]
    stack = []
    on_stack = set()
    index = {}
    low = {}
    comp = {}
    comp_sizes = []

    for start in nodes:
        if start in index:
            continue
        work = [(start, 0)]
        while work:
            v, pi = work[-1]
            if pi == 0:
                index[v] = index_counter[0]
                low[v] = index_counter[0]
                index_counter[0] += 1
                stack.append(v)
                on_stack.add(v)
            recurse = False
            neighbors = adj.get(v, ())
            i = pi
            while i < len(neighbors):
                w = neighbors[i]
                i += 1
                if w not in index:
                    work[-1] = (v, i)
                    work.append((w, 0))
                    recurse = True
                    break
                elif w in on_stack:
                    if index[w] < low[v]:
                        low[v] = index[w]
            if recurse:
                continue
            if low[v] == index[v]:
                size = 0
                cid = len(comp_sizes)
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp[w] = cid
                    size += 1
                    if w == v:
                        break
                comp_sizes.append(size)
            work.pop()
            if work:
                parent = work[-1][0]
                if low[v] < low[parent]:
                    low[parent] = low[v]
    return comp, comp_sizes


def scc_ranks(comp: dict[int, int], comp_sizes: list[int], adj: dict[int, list[int]]) -> tuple[dict[int, int], dict]:
    cid_edges = defaultdict(set)
    for u, neighbors in adj.items():
        cu = comp[u]
        for v in neighbors:
            cv = comp.get(v)
            if cv is not None and cv != cu:
                cid_edges[cu].add(cv)
    outdeg = {c: len(cid_edges.get(c, ())) for c in range(len(comp_sizes))}
    dependents = defaultdict(set)
    for cu, targets in cid_edges.items():
        for cv in targets:
            dependents[cv].add(cu)
    rank = {}
    queue = [c for c, d in outdeg.items() if d == 0]
    r = 0
    for c in queue:
        rank[c] = 0
    while queue:
        nxt = []
        for c in queue:
            for d in dependents.get(c, ()):
                if d in rank:
                    continue
                outdeg[d] -= 1
                if outdeg[d] == 0:
                    rank[d] = r + 1
                    nxt.append(d)
        queue = nxt
        r += 1
    for c in range(len(comp_sizes)):
        rank.setdefault(c, r + 1)
    return rank, {"scc_count": len(comp_sizes), "scc_edges": sum(len(v) for v in cid_edges.values()),
                  "largest_scc": max(comp_sizes) if comp_sizes else 0}


def main() -> int:
    import time
    t_start = time.time()
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--sample", type=int, default=0,
                    help="scan an evenly strided sample of N functions (validation mode)")
    ap.add_argument("--output-dir", default=BATCH_DIR)
    args = ap.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)

    pe = common.PEFile(TARGET_EXE)
    unwind = json.load(open(os.path.join(OUT_DIR, "unwind_tables.json")))
    functions = [f for f in unwind["functions"] if f.get("entry_kind") == "normal"]
    del unwind
    gc.collect()
    imports_doc = json.load(open(os.path.join(OUT_DIR, "iat_classification.json")))
    rtti = json.load(open(os.path.join(OUT_DIR, "rtti_classes.json")))

    # Deterministic scan order by RVA.
    functions.sort(key=lambda f: f["begin_rva"])
    if args.sample and args.sample < len(functions):
        stride = len(functions) / args.sample
        functions = [functions[int(i * stride)] for i in range(args.sample)]
    elif args.limit:
        functions = functions[:args.limit]
    print(f"scanning {len(functions)} functions", flush=True)

    scanner = CfgScanner(pe, functions, imports_doc["imports"], rtti)
    del imports_doc, rtti
    gc.collect()
    print(f"setup done in {time.time() - t_start:.1f}s", flush=True)
    results = {}
    stats = Counter()
    for i, f in enumerate(functions):
        rec = scanner.scan_function(f)
        embedded = []
        for sw in rec["switch_tables"]:
            span = sw["entry_count"] * (8 if sw["kind"] == "absolute_qword" else 4)
            lo, hi = sw["table_rva"], sw["table_rva"] + span
            if rec["begin_rva"] <= lo < rec["end_rva"]:
                embedded.append((lo, min(hi, rec["end_rva"])))
        if embedded:
            # Tables embedded in the .pdata range must not be decoded as code.
            rec = scanner.scan_function(f, merge_ranges(embedded))
            stats["functions_with_embedded_tables"] += 1
            stats["skipped_table_bytes_total"] += rec["skipped_table_bytes"]
        for sw in rec["switch_tables"]:
            stats["switch_kind_" + sw["kind"]] += 1
        results[rec["begin_rva"]] = rec
        if rec["invalid_bytes"]:
            stats["functions_with_invalid_bytes"] += 1
            stats["invalid_bytes_total"] += rec["invalid_bytes"]
        if rec["switch_tables"]:
            stats["functions_with_switch_tables"] += 1
            stats["switch_tables_total"] += len(rec["switch_tables"])
        if rec["simd_insn_count"]:
            stats["functions_with_simd"] += 1
        if rec["avx_insn_count"]:
            stats["functions_with_avx"] += 1
        if rec["x87_insn_count"]:
            stats["functions_with_x87"] += 1
        if rec["atomic_insn_count"]:
            stats["functions_with_atomics"] += 1
        stats["instructions_total"] += rec["insn_count"]
        stats["calls_total"] += len(rec["calls"])
        if i and i % 20000 == 0:
            print(f"  scanned {i}/{len(functions)}", flush=True)

    # Global adjacency over function begins (dedupe, direct+tail edges only).
    print(f"scan done in {time.time() - t_start:.1f}s", flush=True)
    adj = {}
    for begin, rec in results.items():
        targets = sorted({c["target_rva"] for c in rec["calls"]
                          if c["kind"] in ("direct", "tail") and c["target_rva"] in results})
        if targets:
            adj[begin] = targets
    nodes = list(results.keys())
    comp, comp_sizes = tarjan_scc(nodes, adj)
    rank, scc_stats = scc_ranks(comp, comp_sizes, adj)
    print(f"graph done in {time.time() - t_start:.1f}s", flush=True)

    # caller counts
    callers = Counter()
    for begin, targets in adj.items():
        for t in targets:
            callers[t] += 1

    # classify + group
    grouped = defaultdict(list)
    batch_stats = Counter()
    for begin, rec in results.items():
        batch, score, evidence = classify(rec)
        rec["batch"] = batch
        rec["classification_score"] = score
        rec["classification_evidence"] = evidence
        rec["scc_id"] = comp.get(begin, -1)
        rec["scc_size"] = comp_sizes[comp[begin]] if begin in comp else 0
        rec["scc_rank"] = rank.get(comp.get(begin, -1), 0)
        rec["caller_count"] = callers.get(begin, 0)
        rec["callee_count"] = len(adj.get(begin, ()))
        grouped[batch].append(rec)
        batch_stats[batch] += 1

    for batch, entries in grouped.items():
        entries.sort(key=lambda r: (r["scc_rank"], r["begin_rva"]))
        # rank remap inside the batch for a compact deterministic order index
        for i, r in enumerate(entries):
            r["lift_order"] = i

    # cross-batch edges
    cross = Counter()
    for begin, targets in adj.items():
        b = results[begin]["batch"]
        for t in targets:
            bt = results[t]["batch"]
            if bt != b:
                cross[(b, bt)] += 1

    manifest_batches = []
    for batch, title in BATCHES:
        entries = grouped.get(batch, [])
        doc = {
            "schema": "ac-origins-phase1-lifting-batch-v1",
            "batch_id": batch,
            "title": title,
            "generated_utc": common.utc_now(),
            "binary": os.path.basename(TARGET_EXE),
            "image_base": pe.image_base,
            "ordering": "callee-first SCC rank, then RVA",
            "function_count": len(entries),
            "functions": entries,
        }
        path = os.path.join(args.output_dir, batch + ".json")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, separators=(",", ":"), ensure_ascii=False)
            fh.write("\n")
        manifest_batches.append({
            "batch_id": batch,
            "title": title,
            "file": batch + ".json",
            "function_count": len(entries),
            "bytes": os.path.getsize(path),
            "total_size": sum(r["size"] for r in entries),
            "simd_functions": sum(1 for r in entries if "SSE" in r["tags"]),
            "avx_functions": sum(1 for r in entries if "AVX" in r["tags"]),
            "x87_functions": sum(1 for r in entries if "X87" in r["tags"]),
            "atomic_functions": sum(1 for r in entries if "ATOMICS" in r["tags"]),
            "switch_tables": sum(len(r["switch_tables"]) for r in entries),
        })
        print(f"  {batch}: {len(entries)} functions, {os.path.getsize(path)} bytes", flush=True)

    manifest = {
        "schema": "ac-origins-phase1-batch-manifest-v1",
        "generated_utc": common.utc_now(),
        "binary": os.path.basename(TARGET_EXE),
        "image_base": pe.image_base,
        "taxonomy": {
            "b1": "math/simd kernels (tag density + math RTTI/string tokens)",
            "b2": "CRT/runtime/memory/exception/crypto glue (CRT imports + tokens)",
            "b3": "engine core fallback (no strong domain evidence)",
            "b4": "Havok physics/collision/animation (hk* RTTI/string tokens)",
            "b5": "audio/video/Bink (module + token evidence)",
            "b6": "platform/filesystem/threads/online (module + token evidence)",
            "b7": "D3D11/DXGI/Scaleform render frontend (module + token evidence)",
        },
        "classification_note": (
            "The image is stripped; batch assignment is an evidence-scored heuristic over resolved "
            "IAT imports, RTTI vtable references, RIP-relative strings, and ISA tag density. "
            "classification_score is the winning score and classification_evidence lists the "
            "matched tokens. Functions without strong evidence fall back to batch_03_engine_core."
        ),
        "stats": dict(stats),
        "scc": scc_stats,
        "batch_counts": dict(batch_stats),
        "cross_batch_edges": {f"{a}->{b}": n for (a, b), n in cross.most_common(40)},
        "batches": manifest_batches,
    }
    with open(os.path.join(args.output_dir, "batch_manifest.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, indent=1, ensure_ascii=False)
        fh.write("\n")

    print(json.dumps({
        "functions": len(results),
        "instructions": stats["instructions_total"],
        "calls": stats["calls_total"],
        "switch_tables": stats["switch_tables_total"],
        "scc": scc_stats,
        "batch_counts": dict(batch_stats),
        "elapsed_s": round(time.time() - t_start, 1),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
