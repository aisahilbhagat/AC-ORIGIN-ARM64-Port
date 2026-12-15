import pefile, capstone, struct, io, re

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
    print('=== 0x%08X (%s) pdata=%s ===' % (rva, label,
          ('0x%08X-0x%08X' % pdata_of(rva)) if pdata_of(rva) else 'none'))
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
        if n > 260:
            print('  ... (truncated)')
            break
    print()

for r, lbl in [(0x326F0B0, 'tableB[14]'),
               (0x32721FC, 'tableB[08]'),
               (0x3272260, 'tableB[09]'),
               (0x327BE80, 'tableB[10]'),
               (0x6FDF50, 'tableB[06/07]'),
               (0x3474000, 'repeated dispatch'),
               (0x140860, 'writes 0x02000001 to 0x42FFFF8')]:
    dump(r, 0x600, lbl)

print('--- bytes 0x42FFFC0..0x430100 ---')
o = pe.get_offset_from_rva(0x42FFFC0)
b = data[o:o + 0x140]
for i in range(0, len(b), 16):
    print('  %08X  %s' % (0x42FFFC0 + i, b[i:i+16].hex(' ')))
