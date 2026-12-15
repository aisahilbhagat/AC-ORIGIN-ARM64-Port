import pefile, capstone, sys

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

start = int(sys.argv[1], 16)
end = int(sys.argv[2], 16)
off = pe.get_offset_from_rva(start)
code = data[off:off + (end - start)]

for insn in md.disasm(code, start):
    a = insn.address
    note = ''
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            t = a + insn.size + op.mem.disp
            note += '  ; [rip]->0x%08X' % t
    if insn.mnemonic in ('call', 'jmp'):
        try:
            t = int(insn.op_str, 16)
            if t >= base:
                t -= base
            note += '  ; ->0x%08X' % t
        except Exception:
            pass
    print('  %08X  %-20s %-7s %s%s' % (a, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
