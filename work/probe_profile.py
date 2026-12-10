import cProfile, pstats, io, json, sys, time, os
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common

pe = common.PEFile(cfg_scan.TARGET_EXE)
unwind = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
functions = [f for f in unwind["functions"] if f.get("entry_kind") == "normal"]
del unwind
functions.sort(key=lambda f: f["begin_rva"])
# take 40 functions evenly spread, skip tiny thunks
stride = len(functions)//40
subset = [functions[i*stride] for i in range(40)]
subset = [f for f in subset if f["end_rva"]-f["begin_rva"] > 200]
imports_doc = json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rtti = json.load(open(r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"))
scanner = cfg_scan.CfgScanner(pe, subset, imports_doc["imports"], rtti)

pr = cProfile.Profile()
pr.enable()
t0 = time.time()
res = [scanner.scan_function(f) for f in subset]
dt = time.time()-t0
pr.disable()
print("subset", len(subset), "bytes", sum(f["end_rva"]-f["begin_rva"] for f in subset), "insns", sum(r["insn_count"] for r in res), "time", round(dt,3))
s = io.StringIO(); ps = pstats.Stats(pr, stream=s).sort_stats("cumulative"); ps.print_stats(18); print(s.getvalue())
# detector instrumentation: count indirect jmps and lea-rip in subset
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_RIP, X86_OP_IMM
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
ind_reg = ind_rip = lea_rip = 0
for f in subset:
    code = scanner.text_bytes[f["begin_rva"]-scanner.text_lo:f["end_rva"]-scanner.text_lo]
    for insn in md.disasm(code, scanner.ib+f["begin_rva"]):
        if insn.mnemonic == "jmp" and insn.operands:
            o = insn.operands[0]
            if o.type == X86_OP_REG: ind_reg += 1
            elif o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP: ind_rip += 1
        if insn.mnemonic == "lea" and len(insn.operands)>1 and insn.operands[1].type==X86_OP_MEM and insn.operands[1].mem.base==X86_REG_RIP:
            lea_rip += 1
print("indirect jmp reg:", ind_reg, "jmp [rip]:", ind_rip, "lea rip:", lea_rip, "switches found:", sum(len(r["switch_tables"]) for r in res))
for r in res:
    if r["switch_tables"]: print("SW", hex(r["begin_rva"]), r["switch_tables"][:2])
