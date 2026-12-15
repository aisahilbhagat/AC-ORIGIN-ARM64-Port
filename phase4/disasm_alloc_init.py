import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

# ---- build IAT slot -> import name map
iat = {}
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for dll in pe.DIRECTORY_ENTRY_IMPORT:
        nm = dll.dll.decode('latin1')
        for imp in dll.imports:
            if imp.address:
                iat[imp.address - base] = '%s!%s' % (nm, imp.name.decode('latin1') if imp.name else ('ord%d' % imp.ordinal))

def dump(rva, maxn, label):
    print('=== 0x%08X (%s) ===' % (rva, label))
    off = pe.get_offset_from_rva(rva)
    n = 0
    for insn in md.disasm(data[off:off + maxn], base + rva):
        a = insn.address - base
        note = ''
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp - base
                note += '  ; [rip]->0x%08X' % t
                if t in iat:
                    note += ' (%s)' % iat[t]
        if insn.mnemonic in ('call', 'jmp'):
            try:
                note += '  ; ->0x%08X' % (int(insn.op_str, 16) - base)
            except Exception:
                pass
        print('  %08X  %-20s %-6s %s%s' % (a, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
        n += 1
        if insn.mnemonic in ('ret', 'int3'):
            break
        if n > 160:
            print('  ...')
            break
    print()

for slot, lbl in [(0x3492568, 'IAT 3492568'), (0x3492570, 'IAT 3492570'),
                  (0x34925C0, 'IAT 34925C0'), (0x34925C8, 'IAT 34925C8')]:
    print('%s -> %s' % (lbl, iat.get(slot, 'UNKNOWN')))
print()

dump(0x32722D4, 0x120, 'allocator (ecx=1, edx=0x3c8)')
dump(0x327645C, 0x120, 'lock helper 0x327645C')
dump(0x3272F34, 0x80, 'throw helper 0x3272F34')
dump(0x3276414, 0x90, 'opener 0x3276414')
