import json, sys
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_RIP
pe = common.PEFile(cfg_scan.TARGET_EXE)
unwind = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
by = {f["begin_rva"]: f for f in unwind["functions"] if f.get("entry_kind")=="normal"}
del unwind
f = by[0x2f0b657]
sc = cfg_scan.CfgScanner(pe, [f], [], {"classes": []})
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
code = sc.text_bytes[f["begin_rva"]-sc.text_lo:f["end_rva"]-sc.text_lo]
site = 0x2f0b7e3
last={}
count=0
for insn in md.disasm(code, sc.ib+f["begin_rva"]):
    rva = insn.address-sc.ib
    if rva > site: break
    count+=1
    if insn.operands and insn.operands[0].type==X86_OP_REG:
        dst=insn.operands[0].reg
        fam=cfg_scan.REG_FAMILY.get(dst,dst)
        if fam in (cfg_scan.REG_FAMILY.get(15,15),):  # r15 id=15? capstone X86_REG_R15 likely 15? print below
            pass
    if insn.mnemonic in ("lea","mov","movsxd") and insn.operands and insn.operands[0].type==X86_OP_REG:
        print(hex(rva), insn.mnemonic, insn.op_str)
print("total insns to site", count)
