import pefile, capstone, struct, sys

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

pdata_rva, pdata_sz = 0x52AB000, 0x321A00
po = pe.get_offset_from_rva(pdata_rva)
pdata = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, po + i * 12)
    if b:
        pdata.append((b, e))
pdata.sort()

def pdata_of(rva):
    for b, e in pdata:
        if b <= rva < e:
            return b, e
    return None

def dump(rva, maxn, label):
    pb = pdata_of(rva)
    print('=== 0x%08X (%s) pdata=%s ===' % (rva, label,
          ('0x%08X-0x%08X' % pb) if pb else 'none'))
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

for arg in sys.argv[1:]:
    rva = int(arg, 16)
    dump(rva, 0x400, 'requested')
