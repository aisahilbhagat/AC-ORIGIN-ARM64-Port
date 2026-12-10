import json, sys
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

pe = common.PEFile(cfg_scan.TARGET_EXE)
unwind = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
fns = {f["begin_rva"]: f for f in unwind["functions"] if f.get("entry_kind")=="normal"}
del unwind
sc = cfg_scan.CfgScanner(pe, list(fns.values())[:1], [], {"classes": []})
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
sites = [(0x13d14e0,0x13d4ed4),(0x1707d50,0x17080de),(0x7ef850,0x7ef912),(0x2f0b657,0x2f0b7ee)]
for begin, site in sites:
    f = fns.get(begin)
    print("=== func", hex(begin), "site", hex(site), "func range", hex(f["begin_rva"]), hex(f["end_rva"]))
    code = sc.text_bytes[begin-sc.text_lo:site-sc.text_lo+16]
    insns = list(md.disasm(code, sc.ib+begin))
    for insn in insns[-16:]:
        print("  ", hex(insn.address-sc.ib), insn.mnemonic, insn.op_str)
