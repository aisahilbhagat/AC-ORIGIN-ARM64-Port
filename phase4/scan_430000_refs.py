import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__

TARGETS = {0x430000, 0x42FFFF8}

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

# sections
print('--- sections ---')
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('latin1')
    print('  %-8s rva=0x%08X vsize=0x%08X raw=0x%08X' % (name, s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData))

text_rva = 0x1000
text_sz = 0x3491000
off = pe.get_offset_from_rva(text_rva)
buf = data[off:off + text_sz]

print('\n--- RIP-relative or immediate references to targets in .text ---')
hits = 0
for insn in md.disasm(buf, base + text_rva):
    rva = insn.address - base
    if rva >= text_rva + text_sz:
        break
    for op in insn.operands:
        tgt = None
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            tgt = insn.address + insn.size + op.mem.disp - base
        elif op.type == capstone.x86.X86_OP_IMM:
            v = op.imm
            if v in TARGETS or v - base in TARGETS:
                tgt = v if v < base else v - base
        if tgt in TARGETS:
            print('  %08X  %-24s %-8s %s   [tgt=0x%X]' % (rva, insn.bytes.hex(), insn.mnemonic, insn.op_str, tgt))
            hits += 1
            if hits > 200:
                raise SystemExit
print('total refs:', hits)

print('\n--- qword 0x14042FFFF8 stored anywhere in file ---')
pat = struct.pack('<Q', 0x14042FFFF8)
start = 0
n = 0
while True:
    i = data.find(pat, start)
    if i < 0:
        break
    try:
        print('  file off 0x%X -> rva 0x%08X' % (i, pe.get_rva_from_offset(i)))
    except Exception:
        pass
    start = i + 1
    n += 1
    if n > 50:
        break
print('total:', n)
