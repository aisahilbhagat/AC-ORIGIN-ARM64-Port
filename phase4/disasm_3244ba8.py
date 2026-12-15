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

def pdata_of(rva):
    for b, e in pdata:
        if b <= rva < e:
            return b, e
    return None

def dump(rva, n, label, stop=True):
    print('=== 0x%08X (%s) ===' % (rva, label))
    pb = pdata_of(rva)
    print('  .pdata: %s' % (('0x%08X-0x%08X' % pb) if pb else 'none'))
    off = pe.get_offset_from_rva(rva)
    for insn in md.disasm(data[off:off + n], base + rva):
        a = insn.address - base
        note = ''
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp - base
                note += '  ; [rip]->0x%08X' % t
        if insn.mnemonic in ('call', 'jmp') and not note:
            try:
                note = '  ; ->0x%08X' % (int(insn.op_str, 16) - base)
            except Exception:
                pass
        print('  %08X  %-20s %-6s %s%s' % (a, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
        if stop and insn.mnemonic in ('ret', 'jmp', 'int3'):
            break
    print()

dump(0x3244BA8, 120, 'caller (unknown-target b=)', stop=False)
dump(0x3275804, 160, 'missing target (unknown-target a=)', stop=False)

ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc', 'r', encoding='utf-8', errors='ignore').read()
rt = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp', 'r', encoding='utf-8', errors='ignore').read()
shim = set(int(x, 16) for x in re.findall(r'\{0x([0-9A-Fa-f]{8})u, &shim_', rt))
print('--- membership ---')
for r in (0x3244BA8, 0x3275804):
    print('  0x%08X lifted=%s shim=%s' % (r, ('0x%08Xu' % r) in ft, r in shim))
