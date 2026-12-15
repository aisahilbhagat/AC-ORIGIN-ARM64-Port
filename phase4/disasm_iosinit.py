import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def dump(rva, maxn, label):
    print('=== 0x%08X (%s) ===' % (rva, label))
    off = pe.get_offset_from_rva(rva)
    n = 0
    for insn in md.disasm(data[off:off + maxn], base + rva):
        a = insn.address - base
        note = ''
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                note += '  ; [rip]->0x%08X' % (insn.address + insn.size + op.mem.disp - base)
        if insn.mnemonic in ('call', 'jmp'):
            try:
                note += '  ; ->0x%08X' % (int(insn.op_str, 16) - base)
            except Exception:
                pass
        print('  %08X  %-20s %-6s %s%s' % (a, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
        n += 1
        if insn.mnemonic in ('ret', 'int3'):
            break
        if n > 150:
            print('  ...')
            break
    print()

dump(0x326F02C, 0x90, 'rest of EFE0 (jump target 0x326F099..)')
dump(0x3276414, 0xA0, '0x3276414')
dump(0x3276384, 0xC0, '0x3276384')
dump(0x326F0EC, 0xA0, '0x326F0EC')
dump(0x326ECEC, 0x40, 'arg to 0x3276384')
dump(0x326F0B0, 0x40, 'initializer (repeat)')
