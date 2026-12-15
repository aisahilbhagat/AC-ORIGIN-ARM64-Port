import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

rva = 0x3280C38
off = pe.get_offset_from_rva(rva)
for insn in md.disasm(data[off:off + 120], base + rva):
    note = ''
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            note += ' ; [rip]->0x%08X' % (insn.address + insn.size + op.mem.disp - base)
    print('%08X  %-20s %-6s %s%s' % (insn.address - base, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
    if insn.mnemonic in ('ret', 'jmp', 'int3'):
        break
