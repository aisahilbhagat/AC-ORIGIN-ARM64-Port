import json, sys, time
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_RIP

pe = common.PEFile(cfg_scan.TARGET_EXE)
unwind = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
fns = [f for f in unwind["functions"] if f.get("entry_kind")=="normal"]
del unwind
fns.sort(key=lambda f: f["end_rva"]-f["begin_rva"], reverse=True)
big = fns[:300]
imports_doc = json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rtti = json.load(open(r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"))
sc = cfg_scan.CfgScanner(pe, big, imports_doc["imports"], rtti)
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
ind_reg=ind_rip=lea_rip=0; examples=[]
t0=time.time()
for f in big:
    code = sc.text_bytes[f["begin_rva"]-sc.text_lo:f["end_rva"]-sc.text_lo]
    recent=[]
    for insn in md.disasm(code, sc.ib+f["begin_rva"]):
        if insn.mnemonic=="jmp" and insn.operands:
            o=insn.operands[0]
            if o.type==X86_OP_REG:
                ind_reg+=1
                if len(examples)<12: examples.append((hex(f["begin_rva"]), hex(insn.address-sc.ib), insn.mnemonic+" "+insn.op_str))
            elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                ind_rip+=1
        if insn.mnemonic=="lea" and len(insn.operands)>1 and insn.operands[1].type==X86_OP_MEM and insn.operands[1].mem.base==X86_REG_RIP:
            lea_rip+=1
print("300 largest: ind jmp reg", ind_reg, "jmp [rip]", ind_rip, "lea rip", lea_rip, "t", round(time.time()-t0,1))
for e in examples: print(e)
res=[sc.scan_function(f) for f in big]
print("detected switches:", sum(len(r["switch_tables"]) for r in res), "funcs with switches:", sum(1 for r in res if r["switch_tables"]))
for r in res:
    if r["switch_tables"]:
        print(hex(r["begin_rva"]), r["switch_tables"][:2])
