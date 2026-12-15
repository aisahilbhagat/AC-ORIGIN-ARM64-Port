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
        if n > 200:
            print('  ...')
            break
    print()

dump(0x326EFE0, 0x100, 'caller 1 full')
dump(0x326EAF4, 0x140, 'init helper')
dump(0x327E4E4, 0x80, 'addref/init')
dump(0x327E570, 0x80, 'delete old')
dump(0x327E748, 0x80, 'tail of release')
dump(0x3272244, 0x20, 'lock stub')
dump(0x3272298, 0x20, 'unlock stub')

for a in (0x52A7568, 0x477BA30, 0x477BCF0, 0x477BB98, 0x38D9010, 0x477B960, 0x52A71B0):
    off = pe.get_offset_from_rva(a)
    q = struct.unpack_from('<Q', data, off)[0]
    print('data 0x%08X = 0x%016X' % (a, q))
