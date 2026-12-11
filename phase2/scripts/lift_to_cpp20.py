#!/usr/bin/env python3
# Deterministic MS x64 -> C++20 code generator for ACOrigins.exe Phase 2.
# Emits CPUContext-based functions; never prints disassembly or generated source.
import argparse, collections, json, os, re, struct, sys, time
sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lifter"))
from emitter import Emitter                      # noqa: E402
from x86_tables import REG_WRITE, XMM_REGS       # noqa: E402

ROOT = r"F:\AC-ORIGIN"
P1 = os.path.join(ROOT, "phase1", "output")
P2 = os.path.join(ROOT, "phase2")
DATA = os.path.join(P2, "data")
LOGS = os.path.join(P2, "logs")
SRC = os.path.join(P2, "src")
GEN = os.path.join(SRC, "generated")
BLOB_PATH = os.path.join(DATA, "pe_image_blob.bin")
IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
TEXT_END = 0x3492000
MAX_SWITCH = 65536


def log(msg):
    print(msg, flush=True)


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def reg_base(md, rid):
    n = md.reg_name(rid)
    if n in REG_WRITE:
        return REG_WRITE[n][0] or "rax"
    return None


class Unit:
    __slots__ = ("rva", "end", "kind", "batch", "fn", "insns", "labels", "switch_info", "captures")

    def __init__(self, rva, end, kind, batch, fn=None):
        self.rva = rva
        self.end = end
        self.kind = kind
        self.batch = batch
        self.fn = fn
        self.insns = []
        self.labels = set()
        self.switch_info = {}
        self.captures = []


class CodeGen:
    def __init__(self, blob, md, func_rvas, imports_by_iat):
        self.blob = blob
        self.md = md
        self.func_rvas = func_rvas
        self.imports_by_iat = imports_by_iat
        self.emitter = Emitter(md, blob, func_rvas, imports_by_iat, {})
        self.unsupported = collections.Counter()
        self.stats = collections.Counter()

    # ---------------------------------------------------------- disassembly
    def table_targets(self, table_rva, kind, count):
        out = []
        if count <= 0 or count > MAX_SWITCH:
            return out
        n = 4 if kind == "relative_image_i32" else 8
        if table_rva + n * count > len(self.blob):
            return out
        for i in range(count):
            off = table_rva + i * n
            if kind == "relative_image_i32":
                raw = struct.unpack_from("<i", self.blob, off)[0]
                tgt = raw
            else:
                raw = struct.unpack_from("<Q", self.blob, off)[0]
                tgt = raw - IMAGE_BASE
            if TEXT_RVA <= tgt < TEXT_END:
                out.append(int(tgt))
            else:
                out.append(None)
        return out

    def table_ranges(self, fn):
        ranges = []
        for t in fn.get("switch_tables") or []:
            n = 4 if t.get("kind") == "relative_image_i32" else 8
            start = int(t["table_rva"])
            end = start + n * int(t["entry_count"])
            if start < len(self.blob):
                ranges.append((start, min(end, len(self.blob)), t))
        ranges.sort()
        merged = []
        for s, e, t in ranges:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
                merged[-1][2].append(t)
            else:
                merged.append([s, e, [t]])
        return merged

    def disasm_normal(self, unit):
        begin, end = unit.rva, unit.end
        segments = []
        cursor = begin
        ranges = self.table_ranges(unit.fn)
        for s, e, _t in ranges:
            if s > cursor:
                segments.append((cursor, min(s, end)))
            cursor = max(cursor, e)
        if cursor < end:
            segments.append((cursor, end))
        for s, e in segments:
            if e <= s:
                continue
            for insn in self.md.disasm(self.blob[s:e], s):
                if insn.address < end:
                    unit.insns.append(insn)
        unit.labels = self.collect_labels(unit, ranges)

    def disasm_span(self, unit, max_bytes):
        end = min(unit.rva + max_bytes, TEXT_END, len(self.blob))
        for insn in self.md.disasm(self.blob[unit.rva:end], unit.rva):
            unit.insns.append(insn)
            if insn.mnemonic in ("ret", "retn", "retf", "retfq", "jmp", "ljmp") or \
                    insn.mnemonic.startswith("jmp"):
                break
        unit.end = unit.rva + sum(i.size for i in unit.insns)
        unit.labels = self.collect_labels(unit, [])

    def collect_labels(self, unit, ranges):
        insn_addrs = {i.address for i in unit.insns}
        labels = set()
        for insn in unit.insns:
            mn = insn.mnemonic
            ops = insn.operands
            if not ops:
                continue
            if mn.startswith("j") or mn in ("call",):
                if ops[0].type == X86_OP_IMM:
                    t = int(ops[0].imm)
                    if t in insn_addrs:
                        labels.add(t)
        for s, e, tabs in ranges:
            for t in tabs:
                for tgt in self.table_targets(int(t["table_rva"]), t.get("kind"), int(t["entry_count"])):
                    if tgt in insn_addrs:
                        labels.add(tgt)
        return labels

    # ---------------------------------------------------------- switches
    def build_switch_info(self, unit):
        if not unit.fn:
            return
        jmp_index = {i.address: k for k, i in enumerate(unit.insns)}
        for t in unit.fn.get("switch_tables") or []:
            jrva = int(t["insn_rva"])
            k = jmp_index.get(jrva)
            if k is None:
                continue
            insn = unit.insns[k]
            if not (insn.mnemonic == "jmp" or insn.mnemonic.endswith("jmp")):
                continue
            table = int(t["table_rva"])
            idx = self.find_index_reg(unit.insns, k, table)
            if idx is None:
                continue
            idx_expr, cap_rva = idx
            targets = self.table_targets(table, t.get("kind"), int(t["entry_count"]))
            cases = [(i, tgt) for i, tgt in enumerate(targets) if tgt is not None]
            if not cases:
                continue
            var = None
            if cap_rva is not None:
                var = "_swidx_%08X" % table
            unit.switch_info[jrva] = {"index": idx_expr, "var": var, "cases": cases}
            if var:
                unit.captures.append({"rva": cap_rva, "var": var, "expr": idx_expr})
            self.stats["switch_cases"] += len(cases)

    def find_index_reg(self, insns, jmp_k, table_rva):
        loaded = set()
        for j in range(max(0, jmp_k - 64), jmp_k + 1):
            insn = insns[j]
            for op in insn.operands:
                if op.type != X86_OP_MEM:
                    continue
                base_name = self.md.reg_name(op.mem.base) if op.mem.base else ""
                index_name = self.md.reg_name(op.mem.index) if op.mem.index else ""
                disp = int(op.mem.disp)
                if base_name in ("rip", "eip"):
                    ea = insn.address + insn.size + disp
                    if ea != table_rva:
                        continue
                    if index_name and index_name not in ("eiz", "riz"):
                        return self.index_expr(insn, op.mem.index), insn.address
                    if insn.operands and insn.operands[0].type == X86_OP_REG:
                        rb = reg_base(self.md, insn.operands[0].reg)
                        if rb:
                            loaded.add(rb)
                elif not base_name:
                    # absolute-displacement table reference (image is mapped at RVA 0)
                    if disp == table_rva and index_name and index_name not in ("eiz", "riz"):
                        return self.index_expr(insn, op.mem.index), insn.address
                else:
                    rb = reg_base(self.md, op.mem.base) if op.mem.base else None
                    if index_name and index_name not in ("eiz", "riz"):
                        # MSVC often indexes as [image_base_reg + disp32(table) + idx*scale]
                        if disp == table_rva:
                            return self.index_expr(insn, op.mem.index), insn.address
                        if rb in loaded:
                            return self.index_expr(insn, op.mem.index), insn.address
        return None

    def index_expr(self, insn, rid):
        n = self.md.reg_name(rid)
        base, width, _alias = REG_WRITE[n]
        expr = "c." + (base or "rax")
        return expr if width == 8 else ("(%s & 0xffffffffull)" % expr)

    # ---------------------------------------------------------- emission
    def set_switches(self):
        merged = {}
        captures = {}
        for u in self.units:
            merged.update(u.switch_info)
            for cap in u.captures:
                captures.setdefault(cap["rva"], []).append((cap["var"], cap["expr"]))
        self.emitter.switches_by_insn = merged
        self.emitter.switch_captures = captures
        self.stats["native_switches"] = len(merged)

    def emit_unit(self, unit):
        self.emitter.cur_labels = unit.labels
        lines = ["void sub_%08X(CPUContext& c) {" % unit.rva]
        seen = set()
        for cap in unit.captures:
            if cap["var"] in seen:
                continue
            seen.add(cap["var"])
            lines.append("  uint64_t %s = 0;" % cap["var"])
        last = None
        for insn in unit.insns:
            if insn.address in unit.labels:
                lines.append("L_%08X:;" % insn.address)
            out = []
            try:
                self.emitter.emit(insn, out)
            except Exception as exc:
                with open(os.path.join(P2, "logs", "codegen_failure.txt"), "a",
                          encoding="ascii") as lf:
                    ops = []
                    for o in insn.operands:
                        if o.type == X86_OP_REG:
                            ops.append("reg:" + self.md.reg_name(o.reg))
                        elif o.type == X86_OP_MEM:
                            bn = self.md.reg_name(o.mem.base) if o.mem.base else "-"
                            ix = self.md.reg_name(o.mem.index) if o.mem.index else "-"
                            ops.append("mem:%s+%s*%d" % (bn, ix, int(o.mem.scale)))
                        elif o.type == X86_OP_IMM:
                            ops.append("imm")
                        else:
                            ops.append("t%d" % o.type)
                    lf.write("unit=%08X kind=%s insn=%X mn=%s ops=%s err=%r\n" %
                             (unit.rva, unit.kind, insn.address, insn.mnemonic,
                              ",".join(ops), exc))
                raise
            bad = False
            for s in out:
                lines.append("  " + s)
                if "unsupported_insn(" in s:
                    bad = True
            if bad:
                self.unsupported[insn.mnemonic] += 1
            last = insn
        if last is None or not (last.mnemonic in ("ret", "retn", "retf", "retfq", "jmp", "ljmp")
                                or last.mnemonic.startswith("jmp")):
            lines.append("  return;")
        lines.append("}")
        lines.append("")
        return lines

    def emit_named_switch(self, lines, unit):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=0,
                    help="emit only N functions from batch_01 into generated_sample")
    ap.add_argument("--batch", default="", help="restrict to one batch id")
    ap.add_argument("--out", default="", help="output root (default src/generated)")
    ap.add_argument("--shards", type=int, default=128, help="shards for batch_03")
    ap.add_argument("--chunk", type=int, default=2500, help="functions per shard elsewhere")
    ap.add_argument("--tags", default="", help="comma-separated tag filter (SSE,AVX,FMA,AES,X87,ATOMICS)")
    ap.add_argument("--switches", action="store_true", help="sample only functions with switch tables")
    ap.add_argument("--perbatch", type=int, default=0,
                    help="emit N units from every batch plus N thunks/EH handlers")
    ap.add_argument("--offset", type=int, default=0,
                    help="skip the first N units of the selected batch")
    ap.add_argument("--limit", type=int, default=0,
                    help="emit at most N units of the selected batch")
    ap.add_argument("--no-clean", action="store_true",
                    help="append to the output directory instead of wiping it")
    ap.add_argument("--side-units", action="store_true",
                    help="emit only vtable thunks and EH handler units")
    args = ap.parse_args()

    t0 = time.time()
    blob = open(BLOB_PATH, "rb").read()
    log("blob_bytes %d" % len(blob))

    quar = load_json(os.path.join(DATA, "quarantine.json"))
    qset = {int(r["rva"]) for r in quar["records"]}
    thunks_doc = load_json(os.path.join(DATA, "vtable_thunks.json"))
    thunk_rvas = {int(x["rva"]) for x in thunks_doc["thunks"]}
    eh_doc = load_json(os.path.join(DATA, "eh_handlers.json"))
    eh_rvas = {int(x) for x in eh_doc["handlers"]}
    imports = load_json(os.path.join(DATA, "imports.json"))
    imports_by_iat = {}
    for imp in imports:
        imports_by_iat[IMAGE_BASE + int(imp["iat_rva"])] = int(imp["index"])

    batch_files = sorted(f for f in os.listdir(os.path.join(P1, "batches"))
                         if f.startswith("batch_0") and f.endswith(".json"))
    batches = {}
    normal_rvas = set()
    for bf in batch_files:
        d = load_json(os.path.join(P1, "batches", bf))
        batches[d["batch_id"]] = d
        for fn in d["functions"]:
            normal_rvas.add(int(fn["begin_rva"]))
    if args.batch:
        batches = {k: v for k, v in batches.items() if k == args.batch}

    symbol_rvas = normal_rvas | thunk_rvas | eh_rvas | qset
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    cg = CodeGen(blob, md, symbol_rvas, imports_by_iat)

    # ---- build units ----------------------------------------------------
    units_by_batch = collections.OrderedDict()
    for bid, d in batches.items():
        units = []
        for fn in d["functions"]:
            rva = int(fn["begin_rva"])
            if rva in qset:
                continue
            u = Unit(rva, int(fn["end_rva"]), "function", bid, fn)
            units.append(u)
        units.sort(key=lambda u: u.rva)
        units_by_batch[bid] = units

    thunk_units, eh_units = [], []
    for rva in sorted(thunk_rvas):
        if rva in qset or rva in normal_rvas:
            continue
        u = Unit(rva, 0, "thunk", "vtable_thunks")
        thunk_units.append(u)
    for rva in sorted(eh_rvas):
        if rva in qset or rva in normal_rvas or rva in thunk_rvas:
            continue
        u = Unit(rva, 0, "eh", "eh_handlers")
        eh_units.append(u)

    if args.side_units:
        units_by_batch = {}
    if args.batch:
        # Sliced batch runs are function-only; side units are emitted once.
        if not args.side_units:
            thunk_units, eh_units = [], []
        else:
            units_by_batch = {}
        if args.offset or args.limit:
            for bid in list(units_by_batch):
                us = units_by_batch[bid]
                end = args.offset + args.limit if args.limit else len(us)
                units_by_batch[bid] = us[args.offset:end]

    all_units = []
    for bid, units in units_by_batch.items():
        all_units.extend(units)
    all_units.extend(thunk_units)
    all_units.extend(eh_units)
    tagset = {t.strip() for t in args.tags.split(",") if t.strip()}
    if tagset or args.switches:
        keep = []
        for u in all_units:
            if u.kind != "function" or u.fn is None:
                continue
            tags = set(u.fn.get("tags") or [])
            if tagset and not (tags & tagset):
                continue
            if args.switches and not u.fn.get("switch_tables"):
                continue
            keep.append(u)
            if args.sample and len(keep) >= args.sample:
                break
        all_units = keep
        units_by_batch = {"tag_sample": all_units}
        thunk_units, eh_units = [], []
    elif args.sample:
        all_units = [u for u in all_units if u.kind == "function"][:args.sample]
        units_by_batch = {"sample": all_units}
        thunk_units, eh_units = [], []
    elif args.perbatch:
        units_by_batch = {bid: us[:args.perbatch] for bid, us in units_by_batch.items() if us}
        thunk_units = thunk_units[:args.perbatch]
        eh_units = eh_units[:args.perbatch]
        all_units = []
        for us in units_by_batch.values():
            all_units.extend(us)
        all_units.extend(thunk_units)
        all_units.extend(eh_units)

    total = len(all_units)
    log("units total=%d functions=%d thunks=%d eh=%d" %
        (total, sum(len(v) for v in units_by_batch.values()), len(thunk_units), len(eh_units)))

    # ---- disassemble (needed for labels/switches before emission) --------
    t1 = time.time()
    done = 0
    for u in all_units:
        if u.kind == "function":
            cg.disasm_normal(u)
        elif u.kind == "thunk":
            cg.disasm_span(u, 256)
        else:
            cg.disasm_span(u, 1024)
        done += 1
        if done % 20000 == 0:
            log("disasm %d/%d elapsed=%.1fs" % (done, total, time.time() - t1))
    cg.units = all_units
    for u in all_units:
        if u.kind == "function":
            cg.build_switch_info(u)
    cg.set_switches()
    log("disasm_done elapsed=%.1fs insns=%d labels=%d switches=%d" %
        (time.time() - t1, sum(len(u.insns) for u in all_units),
         sum(len(u.labels) for u in all_units), cg.stats["native_switches"]))

    # ---- shard ----------------------------------------------------------
    out_root = args.out or (os.path.join(SRC, "generated_sample") if (args.sample or args.perbatch) else GEN)
    if os.path.isdir(out_root) and not args.no_clean and not args.batch and not args.side_units:
        for root, dirs, files in os.walk(out_root, topdown=False):
            for f in files:
                os.remove(os.path.join(root, f))
            for d in dirs:
                os.rmdir(os.path.join(root, d))
    os.makedirs(out_root, exist_ok=True)

    plan = []   # (dir_name, [units])
    for bid, units in units_by_batch.items():
        if not units:
            continue
        if bid == "batch_03_engine_core" and not args.sample and not (args.offset or args.limit):
            nsh = max(120, min(135, args.shards))
            per = (len(units) + nsh - 1) // nsh
        elif args.offset or args.limit:
            per = max(1, len(units))
        else:
            per = args.chunk
        for k in range(0, len(units), per):
            plan.append((bid, units[k:k + per]))
    for name, lst in (("vtable_thunks", thunk_units), ("eh_handlers", eh_units)):
        for k in range(0, len(lst), args.chunk):
            plan.append((name, lst[k:k + args.chunk]))

    log("files planned=%d" % len(plan))
    t2 = time.time()
    total_lines = 0
    total_bytes = 0
    file_rows = []
    for dirname, units in plan:
        d = os.path.join(out_root, dirname)
        os.makedirs(d, exist_ok=True)
        idx = 0
        while os.path.exists(os.path.join(d, "part_%03d.cpp" % idx)):
            idx += 1
        path = os.path.join(d, "part_%03d.cpp" % idx)
        lines = ["// Auto-generated Phase 2 lifted code. Do not edit.",
                 "#include \"global_symbols.hpp\"", ""]
        for u in units:
            lines.extend(cg.emit_unit(u))
        text = "\n".join(lines)
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.write(text)
        n = len(units)
        total_lines += len(lines)
        total_bytes += len(text)
        file_rows.append({"path": os.path.relpath(path, P2), "units": n,
                          "functions": sum(1 for u in units if u.kind == "function"),
                          "thunks": sum(1 for u in units if u.kind == "thunk"),
                          "eh": sum(1 for u in units if u.kind == "eh"),
                          "bytes": len(text)})
        if len(file_rows) % 20 == 0:
            log("emit files=%d units=%d elapsed=%.1fs" % (len(file_rows), sum(r["units"] for r in file_rows), time.time() - t2))

    summary = {
        "units": total,
        "functions": sum(1 for u in all_units if u.kind == "function"),
        "thunks": sum(1 for u in all_units if u.kind == "thunk"),
        "eh_units": sum(1 for u in all_units if u.kind == "eh"),
        "files": len(file_rows),
        "lines": total_lines,
        "bytes": total_bytes,
        "insns": sum(len(u.insns) for u in all_units),
        "native_switches": cg.stats["native_switches"],
        "switch_cases": cg.stats["switch_cases"],
        "unsupported": int(sum(cg.unsupported.values())),
        "unsupported_mnemonics": dict(cg.unsupported.most_common()),
        "emitter_unknown_direct": cg.emitter.stats.get("unknown_direct", 0),
        "emitter_indirect_calls": cg.emitter.stats.get("indirect_calls", 0),
        "elapsed_s": round(time.time() - t0, 1),
        "files_detail": file_rows,
    }
    os.makedirs(LOGS, exist_ok=True)
    out_log = "codegen_stats_sample.json" if args.sample else "codegen_stats.json"
    with open(os.path.join(LOGS, out_log), "w", encoding="ascii") as f:
        json.dump(summary, f, indent=0)
    log("CODEGEN " + json.dumps({k: v for k, v in summary.items() if k != "files_detail"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
