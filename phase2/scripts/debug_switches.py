#!/usr/bin/env python3
# Diagnose why switch-table jmp sites are not reconstructed. Structural metadata
# only (mnemonics, register names, operand kinds); no raw bytes or text.
import json, os, struct, sys
sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = r"F:\AC-ORIGIN"
P1 = os.path.join(ROOT, "phase1", "output")
P2 = os.path.join(ROOT, "phase2")
BLOB = open(os.path.join(P2, "data", "pe_image_blob.bin"), "rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True

fns = []
for bf in sorted(os.listdir(os.path.join(P1, "batches"))):
    if not (bf.startswith("batch_0") and bf.endswith(".json")):
        continue
    d = json.load(open(os.path.join(P1, "batches", bf), encoding="utf-8"))
    for fn in d["functions"]:
        if fn.get("switch_tables"):
            fns.append(fn)
print("switch_functions", len(fns))
rep = []
for fn in fns[:6]:
    b, e = int(fn["begin_rva"]), int(fn["end_rva"])
    insns = list(md.disasm(BLOB[b:e], b))
    by = {i.address: k for k, i in enumerate(insns)}
    rec = {"fn": hex(b), "n_insns": len(insns), "tables": []}
    for t in fn["switch_tables"][:4]:
        jr = int(t["insn_rva"]); tab = int(t["table_rva"])
        r = {"table": hex(tab), "kind": t["kind"], "count": t["entry_count"]}
        k = by.get(jr)
        r["jmp_found"] = k is not None
        if k is not None:
            ji = insns[k]
            r["jmp_mn"] = ji.mnemonic
            r["jmp_ops"] = [("reg", md.reg_name(o.reg)) if o.type == X86_OP_REG
                            else ("mem",) if o.type == X86_OP_MEM
                            else ("imm",) if o.type == X86_OP_IMM else ("?",)
                            for o in ji.operands]
            hits = []
            for j in range(max(0, k - 64), k + 1):
                it = insns[j]
                for oi, o in enumerate(it.operands):
                    if o.type != X86_OP_MEM:
                        continue
                    bn = md.reg_name(o.mem.base) if o.mem.base else ""
                    ix = md.reg_name(o.mem.index) if o.mem.index else ""
                    disp = int(o.mem.disp)
                    ea = it.address + it.size + disp if bn in ("rip", "eip") else None
                    if ea == tab or disp == tab:
                        hits.append({"at": it.mnemonic, "op": oi, "base": bn, "index": ix,
                                     "scale": int(o.mem.scale), "rip": ea == tab,
                                     "abs": disp == tab, "sh": j - k})
            r["table_mem_hits"] = hits
        rec["tables"].append(r)
    rep.append(rec)
print(json.dumps(rep, indent=1))
