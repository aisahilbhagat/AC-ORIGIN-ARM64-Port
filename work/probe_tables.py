import json, sys, struct
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common
pe = common.PEFile(cfg_scan.TARGET_EXE)
tables = [(0x7f4f38, 8, 0x7ef850, 0x7f5b38), (0x170ae0c, 8, 0x1707d50, 0x170b6ac), (0x2f1000c, 14, 0x2f0b657, 0x2f0fffd)]
for trva, n, flo, fhi in tables:
    s = pe.section_for_rva(trva)
    print("table", hex(trva), "section", s["name"], "raw?", pe.rva_to_off(trva, 4) is not None)
    vals = [pe.read_i32(trva+i*4) for i in range(n)]
    print("  raw i32:", [hex(v & 0xffffffff) for v in vals])
    print("  as rva :", [hex(v & 0xffffffff) for v in vals])
    print("  table+ :", [hex((trva+v) & 0xffffffff) for v in vals])
    print("  in func?", [flo <= (v & 0xffffffff) < fhi for v in vals])
    print("  in text?", [0x1000 <= (v & 0xffffffff) < 0x3492000 for v in vals])
    print("  table-rel in .text?", [0x1000 <= ((trva+v) & 0xffffffff) < 0x3492000 for v in vals])
    # disasm target of first entry as rva
    t = vals[0] & 0xffffffff
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        code = pe.read_rva(t, 16)
        ins = next(md.disasm(code, pe.image_base + t))
        print("  first target insn:", hex(t), ins.mnemonic, ins.op_str)
    except Exception as e:
        print("  first target disasm failed:", e)
