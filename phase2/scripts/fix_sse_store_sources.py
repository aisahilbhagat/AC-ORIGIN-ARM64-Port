"""Repair lifted SSE/AVX register-to-memory stores.

The old emitter passed the *source* XMM register to mem_ea() for
`mov* [mem], xmm/ymm`, producing `sps(dst, _mm_loadu_ps((const float*)0))`.
Clang treats the NULL load as UB and deletes the rest of the function.

This script re-decodes each affected guest instruction from ACOrigins.exe,
bounds the function by its .pdata record, matches the generated destination
EA string against the real ModR/M EA, and rewrites the value operand to the
correct `c.xmm[N].<view>`.

Usage:
  python fix_sse_store_sources.py                 # report only (default 3 shards)
  python fix_sse_store_sources.py --write         # apply (default 3 shards)
  python fix_sse_store_sources.py --all --write   # all generated shards
  python fix_sse_store_sources.py --files a.cpp b.cpp --write
"""
import argparse
import os
import re
import struct
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lifter"))

import pefile  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402
from capstone.x86 import X86_OP_REG, X86_OP_MEM  # noqa: E402
from emitter import Emitter  # noqa: E402
from x86_tables import XMM_REGS  # noqa: E402

PE_PATH = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe"
GEN_ROOT = r"F:\AC-ORIGIN\phase2\src\generated"
XCU_SHARDS = [
    os.path.join(GEN_ROOT, "batch_03_engine_core", "part_000.cpp"),
    os.path.join(GEN_ROOT, "batch_07_d3d11_render_frontend", "part_000.cpp"),
    os.path.join(GEN_ROOT, "batch_01_math_simd", "part_000.cpp"),
]

FUNC_RE = re.compile(r"^void sub_([0-9A-F]{8})\(CPUContext& c\) \{")
BAD_RE = re.compile(
    r"^(\s*)(sps|spd|sdq)\((.*), _mm_(?:load|loadu)_(ps|pd|si128)"
    r"\(\(const [^)]*\)\(\(0\)\)\)\);\s*$"
)
MOVE_RE = re.compile(r"^v?(movaps|movups|movapd|movupd|movdqa|movdqu|movq)$")
KIND_OF = {"sps": ("f", "ps"), "spd": ("d", "pd"), "sdq": ("i", "si128")}
KIND_OF_MNEM = {
    "movaps": "f", "movups": "f", "vmovaps": "f", "vmovups": "f",
    "movapd": "d", "movupd": "d", "vmovapd": "d", "vmovupd": "d",
    "movdqa": "i", "movdqu": "i", "vmovdqa": "i", "vmovdqu": "i",
    "movq": "i", "vmovq": "i",
}


def load_pdata(pe):
    """Return {begin_rva: end_rva} for every RUNTIME_FUNCTION."""
    out = {}
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    if not dd.VirtualAddress or not dd.Size:
        return out
    data = pe.get_data(dd.VirtualAddress, dd.Size)
    for off in range(0, len(data) - 11, 12):
        begin, end, unwind = struct.unpack_from("<III", data, off)
        if begin and end:
            out[begin] = end
    return out


def extract_functions_lines(lines):
    """Yield (rva, [(line_no, line), ...]) for each top-level sub_* body."""
    cur_rva, cur = None, []
    for ln, line in enumerate(lines, 1):
        m = FUNC_RE.match(line)
        if m:
            if cur_rva is not None:
                yield cur_rva, cur
            cur_rva, cur = int(m.group(1), 16), [(ln, line)]
        elif cur_rva is not None:
            cur.append((ln, line))
    if cur_rva is not None:
        yield cur_rva, cur


def extract_functions(path):
    with open(path, "r", encoding="ascii", errors="replace") as f:
        yield from extract_functions_lines(f.readlines())


def read_range(pe, blob, begin, end):
    """PE RVA range -> raw bytes (section raw pointers differ from RVAs)."""
    off = pe.get_offset_from_rva(begin)
    return blob[off:off + (end - begin)]


def store_candidates(md, em, data, begin):
    """Decode a function range and return [(ea, kind, reg_name, addr)] stores."""
    out = []
    for insn in md.disasm(data, begin):
        if not MOVE_RE.match(insn.mnemonic):
            continue
        ops = insn.operands
        if len(ops) != 2 or ops[0].type != X86_OP_MEM or ops[1].type != X86_OP_REG:
            continue
        reg = md.reg_name(ops[1].reg)
        if not (reg.startswith("xmm") or reg.startswith("ymm")):
            continue
        out.append((em.mem_ea(insn, ops[0]), KIND_OF_MNEM[insn.mnemonic], reg, insn.address))
    return out


def fallback_end(md, data, begin, need):
    """Bounded sweep for frameless functions: stop after `need` stores and a
    terminating ret/int3, or 4 KiB."""
    limit = begin + min(len(data), 0x1000)
    seen = 0
    for insn in md.disasm(data, begin):
        if MOVE_RE.match(insn.mnemonic) and len(insn.operands) == 2 and \
                insn.operands[0].type == X86_OP_MEM and insn.operands[1].type == X86_OP_REG:
            seen += 1
        if seen >= need and insn.mnemonic in ("ret", "retf", "retfq", "int3"):
            return insn.address + insn.size
    return limit


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", nargs="*", default=[])
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--write", action="store_true")
    # A single unmatched store used to discard every other fix in the shard.
    # Keep already-matched function rewrites and leave only the failed
    # function's lines untouched.
    ap.add_argument("--keep-partial", action="store_true")
    args = ap.parse_args()

    files = args.files
    if not files:
        files = XCU_SHARDS if not args.all else [
            os.path.join(dp, fn)
            for dp, _dn, fns in os.walk(GEN_ROOT) for fn in fns if fn.endswith(".cpp")
        ]

    pe = pefile.PE(PE_PATH, fast_load=True)
    blob = open(PE_PATH, "rb").read()
    pdata = load_pdata(pe)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    em = Emitter(md, blob, set(), {}, {})

    total_bad = total_fixed = total_fail = 0
    for path in files:
        if not os.path.exists(path):
            print("MISSING", path)
            total_fail += 1
            continue
        with open(path, "r", encoding="ascii", errors="replace") as f:
            all_lines = f.readlines()
        prefix = []
        for line in all_lines:
            if FUNC_RE.match(line):
                break
            prefix.append(line)
        lines_out = list(prefix)
        file_bad = file_fixed = file_fail = 0
        funcs_seen = 0
        for rva, body in extract_functions_lines(all_lines):
            funcs_seen += 1
            bad = [(ln, ln_text) for ln, ln_text in body if BAD_RE.match(ln_text)]
            if not bad:
                lines_out.extend(t for _, t in body)
                continue
            file_bad += len(bad)
            end = pdata.get(rva)
            if end is None:
                data = read_range(pe, blob, rva, rva + 0x1000)
                end = fallback_end(md, data, rva, len(bad))
            data = read_range(pe, blob, rva, end)
            cands = store_candidates(md, em, data, rva)
            done = {}
            seen_key = {}
            ok = True
            for ln, text in bad:
                m = BAD_RE.match(text)
                indent, helper, dest, _src = m.groups()
                want_kind, want_src = KIND_OF[helper]
                matches = [i for i, (ea, kind, reg, addr) in enumerate(cands)
                           if ea == dest and kind == want_kind]
                if matches:
                    n = seen_key.get((dest, want_kind), 0)
                    seen_key[(dest, want_kind)] = n + 1
                    pick = matches[min(n, len(matches) - 1)]
                else:
                    pick = None
                if pick is None:
                    print("%s:%d sub_%08X no PE store matches %s (dest %s, kind %s)"
                          % (path, ln, rva, helper, dest, want_kind))
                    ok = False
                    break
                ea, kind, reg, addr = cands[pick]
                if not reg.startswith("xmm"):
                    print("%s:%d sub_%08X matched %s at %X has non-xmm source %s"
                          % (path, ln, rva, helper, addr, reg))
                    ok = False
                    break
                i = XMM_REGS[reg][0]
                view = KIND_OF[helper][0]
                eol = text[len(text.rstrip("\r\n")):]
                done[ln] = "%s%s(%s, c.xmm[%d].%s);%s" % (
                    indent, helper, dest, i, view, eol)
            if not ok:
                file_fail += len(bad)
                lines_out.extend(t for _, t in body)
                continue
            file_fixed += len(bad)
            for ln, text in body:
                lines_out.append(done.get(ln, text))
        total_bad += file_bad
        total_fixed += file_fixed
        total_fail += file_fail
        print("%s: bad=%d fixed=%d fail=%d funcs=%d"
              % (path, file_bad, file_fixed, file_fail, funcs_seen))
        if args.write and (file_fail == 0 or args.keep_partial):
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="ascii", newline="\n") as f:
                f.writelines(lines_out)
            os.replace(tmp, path)

    print("TOTAL bad=%d fixed=%d fail=%d%s"
          % (total_bad, total_fixed, total_fail, "" if args.write else " (dry run)"))


if __name__ == "__main__":
    main()
